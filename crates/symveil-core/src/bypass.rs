//! Detector for TCP connections from a client process tree.
//!
//! Reads `/proc/<pid>/fd` and `/proc/<pid>/net/tcp` for the current user.
//! A connection whose remote port is not the proxy port, and whose remote
//! address is not loopback, is reported. The scan is the process tree of
//! the client this launch started. This does not close the socket, change
//! routing, or stop the process. SymVeil does not sandbox the client.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::watch::WatchHub;

const CLIENTS: &[&str] = &["claude", "gemini", "agy"];
/// Connected or connecting. `CLOSE_WAIT` stays: the fd is still open after the
/// peer has closed. `LISTEN` and `TIME_WAIT` are not in this list.
const ACTIVE: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09, 0x0b];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConn {
    pub remote: String,
    pub port: u16,
    pub state: u8,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    /// `claude`, `gemini`, or `agy`: the root of the process tree.
    pub client: String,
    /// Process that owns the socket. It may be a child of `client`.
    pub pid: u32,
    pub remote: String,
}

pub fn is_client_name(name: &str) -> bool {
    CLIENTS.contains(&name)
}

/// An open or opening TCP connection to a port other than the proxy.
/// Loopback is the proxy, a local helper, or another process on this
/// machine. It is not a bypass.
pub fn is_bypass(proxy_port: u16, conn: &TcpConn) -> bool {
    conn.port != 0
        && conn.port != proxy_port
        && ACTIVE.contains(&conn.state)
        && !is_loopback(&conn.remote)
}

/// `127.0.0.0/8`, `::1`, and IPv4-mapped loopback.
pub fn is_loopback(remote: &str) -> bool {
    let Some((addr, _)) = remote.rsplit_once(':') else {
        return false;
    };
    if addr == "::1" || addr == "0:0:0:0:0:0:0:1" {
        return true;
    }
    if let Some(mapped) = addr.strip_prefix("::ffff:") {
        return ipv4_loopback(mapped);
    }
    if let Some(rest) = addr.strip_prefix("0:0:0:0:0:ffff:") {
        return mapped_v6_loopback(rest);
    }
    ipv4_loopback(addr)
}

fn ipv4_loopback(addr: &str) -> bool {
    let parts: Vec<&str> = addr.split('.').collect();
    parts.len() == 4 && parts[0] == "127" && parts.iter().all(|part| !part.is_empty())
}

fn mapped_v6_loopback(rest: &str) -> bool {
    let mut words = rest.split(':');
    let (Some(high), Some(_low)) = (words.next(), words.next()) else {
        return false;
    };
    if words.next().is_some() {
        return false;
    }
    let Ok(high) = u16::from_str_radix(high, 16) else {
        return false;
    };
    (high >> 8) == 0x7f
}

pub fn alarm_line(alarm: &Alarm) -> String {
    format!(
        "symveil: BYPASS detector: {} pid {} connected to {}. This is a detector, not enforcement. SymVeil does not sandbox the client.",
        alarm.client, alarm.pid, alarm.remote
    )
}

/// TCP sockets owned by `pid` in its network namespace.
pub fn connections(pid: u32) -> Vec<TcpConn> {
    let inodes = socket_inodes(pid);
    if inodes.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (name, v6) in [("tcp", false), ("tcp6", true)] {
        let path = format!("/proc/{pid}/net/{name}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let Some(conn) = parse_tcp_line(line, v6) else {
                continue;
            };
            if inodes.contains(&conn.inode) {
                found.push(conn);
            }
        }
    }
    found
}

/// Poll once a second. Each new remote is printed on stderr and, when a
/// watcher is connected, queued for `symveil watch`. A full queue drops the
/// watch copy. The stderr line is not dropped.
pub async fn run(proxy_port: u16, client_root: Option<u32>, watch: Option<Arc<WatchHub>>) {
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    loop {
        let found = tokio::task::spawn_blocking(move || scan(proxy_port, client_root))
            .await
            .unwrap_or_default();
        let mut live = HashSet::new();
        for alarm in &found {
            let key = (alarm.pid, alarm.remote.clone());
            live.insert(key.clone());
            if seen.insert(key) {
                eprintln!("{}", alarm_line(alarm));
                if let Some(hub) = &watch {
                    hub.bypass(&alarm.client, alarm.pid, &alarm.remote);
                }
            }
        }
        seen.retain(|key| live.contains(key));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// TCP connections from the process tree of `client_root` to a port other
/// than `proxy_port`. `None` reports nothing: there is no session to scope
/// to, and other clients on the machine are not this launch.
pub fn scan(proxy_port: u16, client_root: Option<u32>) -> Vec<Alarm> {
    let Some(root) = client_root else {
        return Vec::new();
    };
    let procs = read_procs();
    if procs.is_empty() {
        return Vec::new();
    }
    let mut alarms = Vec::new();
    for (pid, client) in scoped_clients(root, &procs) {
        for conn in connections(pid) {
            if is_bypass(proxy_port, &conn) {
                alarms.push(Alarm {
                    client: client.to_string(),
                    pid,
                    remote: conn.remote,
                });
            }
        }
    }
    alarms
}

/// Pids in `root`'s tree that are `claude`, `gemini`, or `agy`, or a
/// descendant of one of those. The label is the nearest client name.
fn scoped_clients(root: u32, procs: &[Proc]) -> Vec<(u32, &'static str)> {
    if !procs.iter().any(|proc| proc.pid == root) {
        return Vec::new();
    }
    let mut tree = Vec::new();
    collect_tree(root, procs, &mut tree);
    let mut out = Vec::new();
    for pid in tree {
        let Some(proc) = procs.iter().find(|proc| proc.pid == pid) else {
            continue;
        };
        if let Some(label) = client_label(proc) {
            out.push((pid, label));
            continue;
        }
        if let Some(label) = ancestor_client(pid, root, procs) {
            out.push((pid, label));
        }
    }
    out
}

fn ancestor_client(pid: u32, root: u32, procs: &[Proc]) -> Option<&'static str> {
    let mut current = pid;
    for _ in 0..procs.len() {
        let proc = procs.iter().find(|proc| proc.pid == current)?;
        if current != pid {
            if let Some(label) = client_label(proc) {
                return Some(label);
            }
        }
        if current == root {
            return None;
        }
        current = proc.ppid;
    }
    None
}

struct Proc {
    pid: u32,
    ppid: u32,
    comm: String,
    argv0: String,
}

fn client_label(proc: &Proc) -> Option<&'static str> {
    if is_client_name(&proc.argv0) {
        return CLIENTS.iter().copied().find(|name| *name == proc.argv0);
    }
    if is_client_name(&proc.comm) {
        return CLIENTS.iter().copied().find(|name| *name == proc.comm);
    }
    None
}

fn collect_tree(root: u32, procs: &[Proc], out: &mut Vec<u32>) {
    out.push(root);
    let mut added = true;
    while added {
        added = false;
        for proc in procs {
            if proc.ppid != 0 && out.contains(&proc.ppid) && !out.contains(&proc.pid) {
                out.push(proc.pid);
                added = true;
            }
        }
    }
}

fn read_procs() -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut procs = Vec::new();
    for entry in dir.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Some((comm, ppid)) = read_status(pid) else {
            continue;
        };
        procs.push(Proc {
            pid,
            ppid,
            comm,
            argv0: argv0_basename(pid),
        });
    }
    procs
}

fn read_status(pid: u32) -> Option<(String, u32)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut comm = None;
    let mut ppid = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            comm = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse().ok();
        }
        if comm.is_some() && ppid.is_some() {
            break;
        }
    }
    Some((comm?, ppid?))
}

fn argv0_basename(pid: u32) -> String {
    let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return String::new();
    };
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let Ok(argv0) = std::str::from_utf8(&bytes[..end]) else {
        return String::new();
    };
    Path::new(argv0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_string()
}

fn socket_inodes(pid: u32) -> HashSet<u64> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return HashSet::new();
    };
    let mut inodes = HashSet::new();
    for entry in dir.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let Some(text) = target.to_str() else {
            continue;
        };
        let Some(rest) = text.strip_prefix("socket:[") else {
            continue;
        };
        let Some(num) = rest.strip_suffix(']') else {
            continue;
        };
        if let Ok(inode) = num.parse() {
            inodes.insert(inode);
        }
    }
    inodes
}

pub fn parse_tcp_line(line: &str, v6: bool) -> Option<TcpConn> {
    let mut fields = line.split_whitespace();
    let _slot = fields.next()?;
    let _local = fields.next()?;
    let remote = fields.next()?;
    let state = u8::from_str_radix(fields.next()?, 16).ok()?;
    // tx_queue, tr, retrnsmt, uid, timeout, inode.
    let inode = fields.nth(5)?.parse().ok()?;
    let (addr, port_hex) = remote.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if v6 {
        format_v6(addr)?
    } else {
        format_v4(addr)?
    };
    Some(TcpConn {
        remote: format!("{ip}:{port}"),
        port,
        state,
        inode,
    })
}

fn format_v4(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    bytes.reverse();
    Some(format!(
        "{}.{}.{}.{}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    ))
}

fn format_v6(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let chunk = &hex[word * 8..word * 8 + 8];
        for index in 0..4 {
            bytes[word * 4 + index] =
                u8::from_str_radix(&chunk[index * 2..index * 2 + 2], 16).ok()?;
        }
        bytes[word * 4..word * 4 + 4].reverse();
    }
    let mut parts = Vec::with_capacity(8);
    for index in 0..8 {
        let value = u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
        parts.push(format!("{value:x}"));
    }
    Some(parts.join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_reads_a_remote_and_skips_the_proxy_port() {
        // 10.1.2.3:443, established. Address bytes are little-endian on the line.
        let line = "  0: 0100007F:1F90 0302010A:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 999 1 00000000 100 0 0 10 0";
        let conn = parse_tcp_line(line, false).unwrap();
        assert_eq!(conn.remote, "10.1.2.3:443");
        assert_eq!(conn.port, 443);
        assert_eq!(conn.inode, 999);
        assert!(is_bypass(8787, &conn));
        assert!(!is_bypass(443, &conn));
        let listen = parse_tcp_line(
            "  1: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 5 1 00000000 100 0 0 10 0",
            false,
        )
        .unwrap();
        assert!(!is_bypass(8787, &listen));
        assert!(is_client_name("claude"));
        assert!(is_client_name("gemini"));
        assert!(is_client_name("agy"));
        assert!(!is_client_name("symveil"));
        let alarm = Alarm {
            client: "claude".into(),
            pid: 4,
            remote: conn.remote.clone(),
        };
        let line = alarm_line(&alarm);
        assert!(line.contains("10.1.2.3:443"), "{line}");
        assert!(line.contains("detector"), "{line}");
        assert!(line.contains("does not sandbox"), "{line}");
        assert!(is_loopback("127.0.0.1:60034"));
        assert!(is_loopback("127.0.0.1:1"));
        assert!(is_loopback("0:0:0:0:0:0:0:1:443"));
        assert!(is_loopback("::1:443"));
        assert!(is_loopback("0:0:0:0:0:ffff:7f00:1:60034"));
        assert!(is_loopback("::ffff:127.0.0.1:60034"));
        assert!(!is_loopback("10.1.2.3:443"));
        assert!(!is_loopback("8.8.8.8:53"));
        let local = parse_tcp_line(
            "  0: 0100007F:1F90 0100007F:EA60 01 00000000:00000000 00:00000000 00000000 1000 0 999 1 00000000 100 0 0 10 0",
            false,
        )
        .unwrap();
        assert_eq!(local.remote, "127.0.0.1:60000");
        assert!(!is_bypass(8787, &local));
    }

    #[test]
    fn scan_stays_inside_the_launched_client_tree() {
        let procs = vec![
            proc(10, 1, "bash"),
            proc(11, 10, "claude"),
            proc(12, 11, "node"),
            proc(20, 1, "claude"),
            proc(21, 20, "node"),
            proc(30, 1, "agy"),
        ];
        assert_eq!(
            scoped_clients(10, &procs),
            vec![(11, "claude"), (12, "claude")]
        );
        assert!(scoped_clients(20, &procs).iter().any(|(pid, _)| *pid == 20));
        assert!(scoped_clients(20, &procs).iter().any(|(pid, _)| *pid == 21));
        assert!(!scoped_clients(20, &procs).iter().any(|(pid, _)| *pid == 11));
        assert!(scoped_clients(99, &procs).is_empty());
        assert_eq!(scoped_clients(30, &procs), vec![(30, "agy")]);
    }

    fn proc(pid: u32, ppid: u32, name: &str) -> Proc {
        Proc {
            pid,
            ppid,
            comm: name.to_string(),
            argv0: name.to_string(),
        }
    }

    #[test]
    fn flags_a_direct_connection_from_this_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let pid = std::process::id();
        let mut matched = None;
        for _ in 0..50 {
            if let Some(conn) = connections(pid).into_iter().find(|conn| conn.port == port) {
                matched = Some(conn);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let conn = matched.unwrap_or_else(|| panic!("detector missed 127.0.0.1:{port}"));
        assert!(conn.remote.starts_with("127.0.0.1:"), "{}", conn.remote);
        // Loopback used to be flagged. It is the proxy or another local
        // socket, so a non-proxy loopback port is not a bypass.
        assert!(
            !is_bypass(1, &conn),
            "loopback must not be flagged: {conn:?}"
        );
        assert!(!is_bypass(port, &conn), "the proxy port is not a bypass");
        drop(stream);
        let _ = accepted.join();
    }
}
