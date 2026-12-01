//! Ordinary words that must not become symbol or host rules.
//!
//! A learned symbol is a literal the proxy matches in every request. Tool
//! names, JSON Schema keywords, agent field names, common English words, and
//! very short tokens match thousands of times in a coding prompt. Hosts and
//! domains are dropped only when the whole name is one of those tokens, or
//! every label is a tool, schema, or agent token. A hostname that still has a
//! distinctive label stays.

use std::collections::HashSet;
use std::sync::LazyLock;

use crate::literals::literal_pattern;

static ENGLISH: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::new();
    for word in STRICT.iter().copied().chain(WORDS.split_whitespace()) {
        set.insert(word);
    }
    set
});

static STRICT_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| STRICT.iter().copied().collect());

/// Tool names, schema keywords, and agent fields. A host is dropped when
/// every label is in this set. A symbol made only of these parts is dropped.
const STRICT: &[&str] = &[
    "additionalproperties",
    "agent",
    "allof",
    "anyof",
    "arguments",
    "array",
    "askuserquestion",
    "assistant",
    "bash",
    "boolean",
    "cache",
    "cache_control",
    "call",
    "call_id",
    "computer",
    "const",
    "contains",
    "content",
    "control",
    "custom",
    "default",
    "definitions",
    "defs",
    "deprecated",
    "description",
    "discriminator",
    "edit",
    "else",
    "enum",
    "enterplanmode",
    "examples",
    "exitplanmode",
    "false",
    "fetch",
    "format",
    "function",
    "function_call",
    "function_call_output",
    "glob",
    "grep",
    "id",
    "if",
    "input",
    "input_schema",
    "input_text",
    "integer",
    "items",
    "killshell",
    "listmcpresources",
    "lsp",
    "maxcontains",
    "maximum",
    "maxitems",
    "maxlength",
    "max_tokens",
    "message",
    "messages",
    "metadata",
    "mincontains",
    "minimum",
    "minitems",
    "minlength",
    "model",
    "multiedit",
    "name",
    "notebookedit",
    "not",
    "null",
    "nullable",
    "number",
    "object",
    "oneof",
    "output",
    "output_text",
    "parameters",
    "pattern",
    "patternproperties",
    "prefixitems",
    "properties",
    "propertynames",
    "read",
    "readmcpresource",
    "readonly",
    "required",
    "role",
    "run_terminal_command",
    "schema",
    "search",
    "session_title",
    "signature",
    "skill",
    "stop_reason",
    "stream",
    "string",
    "str_replace_editor",
    "system",
    "task",
    "taskoutput",
    "taskstop",
    "temperature",
    "text",
    "text_editor",
    "then",
    "thinking",
    "title",
    "todowrite",
    "tool",
    "tool_call_id",
    "tool_calls",
    "tool_choice",
    "tool_result",
    "tool_use",
    "tool_use_id",
    "tools",
    "toolsearch",
    "true",
    "type",
    "uniqueitems",
    "user",
    "web",
    "webfetch",
    "websearch",
    "web_fetch",
    "web_search",
    "write",
    "writeonly",
];

/// Common English, programming words, and calendar tokens. Whole-token
/// symbols only. A multi-label host is not dropped because one label is here.
const WORDS: &str = "
a about above after again against all also always am an and another any are
around as at back be because been before being below between both but by can
cannot could did do does doing done down during each either enough even ever
every few first for from further get got had has have having he her here hers
him his how i if in into is it its itself just last least less let like made
make many may me might more most much must my myself never no nor not now of
off on once only or other our ours out over own per please put rather really
same see she should so some still such than that the their theirs them then
there these they this those through to too under until up upon us very was we
were what when where which while who whom why will with within without would
you your yours
able accept access account action add address allow almost already although
among amount answer appear apply area argument author available away base
become begin believe best better bit body book both bring build built business
call came case cause change character check child city class clear close code
come common company complete consider continue control copy cost country course
create current data date day decide describe detail develop device difference
different direction display document drive during early easy effect eight else
empty end enough environment error even event ever every example expect
experience explain eye face fact fall family far feel few field file final find
fine finish first five follow form found four free friend from full further
game general get give given go good government great group grow had half hand
happen hard has have head health help her here high history hold home hope
host hour house how however human idea identify image important include
increase indeed information inside instead interest into issue item itself
job join just keep key kind know known large last late later law lead learn
least leave left length less let letter level life light like likely line
list little live local long look lose lot love low machine made main major
make man many mark market matter may maybe mean measure meet member memory
mention method middle might mind minute miss model moment money month more
morning most mother move much music must my name nation near nearly need
network never new news next night nine no none nor north not note nothing now
number occur of off offer office often oh oil old on once one only open
operate operation option or order organization original other our out outside
over own page paper parent part particular party pass past pattern pay people
per perform perhaps period person phone pick picture place plan plant play
please point policy political poor popular population position possible power
practice prepare present president pretty prevent price private probably
problem process produce product program project property protect provide
public pull purpose push put quality question quick quite rate rather reach
read ready real reason receive recent record red reduce reflect region
relate relationship remember remove report represent require research resource
respond response rest result return reveal rich right rise road room rule run
same save say school science score sea season seat second section security see
seem sell send sense sentence series serious serve service set seven several
sex shall share she short should show side sign significant similar simple
simply since sing single sister sit site situation six size small so social
society some someone something sometimes son soon sort sound source south
space speak special specific speech spend sport spring staff stage stand
standard star start state statement station stay step still stock stop store
story strategy street strong structure student study stuff style subject
success such suddenly suggest summer support sure system table take talk task
tax teach team technology tell ten tend term test than thank that the their
them then theory there these they thing think third this those though thought
thousand three through throughout throw thus time to today together too top
total toward town trade traditional training travel treat tree trial trip
trouble true try turn twelve twenty two type under understand unit until up
upon us use used user usually value various very view visit voice vote wait
walk wall want war watch water way we weapon week weigh well west what
whatever when where whether which while white who whole whom whose why wide
wife will win wind window wish with within without woman wonder word work
worker world would write writer wrong yard yeah year yes yet you young your
threshold compile author date subject fake real print echo home line cell
access company product repository sensor workflow metadata monday tuesday
wednesday thursday friday saturday sunday january february march april june
july august september october november december localhost example invalid
password secret token readme license copyright software version config setting
enable disable client server service handler manager utility helper common
internal external buffer message request response context status code path
item list map key index size count length offset limit total start end source
target input output result error string number boolean object array function
class method module package import export public private static final async
await self super init main build release debug unknown empty null void unit
true false none
";

/// A symbol literal the proxy must not install.
pub fn is_dropped_symbol(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower.starts_with("mcp__") || lower.starts_with("mcp_") {
        return true;
    }
    let alnum = lower
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .count();
    if alnum > 0 && alnum < 4 {
        return true;
    }
    if ENGLISH.contains(lower.as_str()) {
        return true;
    }
    if lower.contains('_') || lower.contains('-') {
        let parts: Vec<&str> = lower
            .split(['_', '-'])
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() >= 2 && parts.iter().all(|part| STRICT_SET.contains(part)) {
            return true;
        }
    }
    false
}

/// A host or domain literal the proxy must not install.
///
/// `read.bash` is two tool names. `db.tundrahorn.example` keeps the
/// distinctive label and stays.
pub fn is_dropped_host(text: &str) -> bool {
    let lower = text.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if !lower.contains('.') {
        return is_dropped_symbol(&lower);
    }
    let labels: Vec<&str> = lower.split('.').filter(|label| !label.is_empty()).collect();
    !labels.is_empty() && labels.iter().all(|label| STRICT_SET.contains(label))
}

pub fn dropped_symbol_regex(regex: &str) -> bool {
    match literal_pattern(regex) {
        Some(literal) => is_dropped_symbol(&literal.text),
        None => false,
    }
}

pub fn dropped_host_regex(regex: &str) -> bool {
    match literal_pattern(regex) {
        Some(literal) => is_dropped_host(&literal.text),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{dropped_host_regex, dropped_symbol_regex, is_dropped_host, is_dropped_symbol};

    #[test]
    fn tool_names_schema_words_and_short_tokens_are_dropped() {
        for word in [
            "Bash",
            "Read",
            "Write",
            "Grep",
            "Glob",
            "WebFetch",
            "type",
            "properties",
            "required",
            "enum",
            "content",
            "role",
            "the",
            "ok",
            "file",
            "string",
            "threshold",
            "mcp__x__y",
            "tool_use",
            "input_schema",
            "cache_control",
        ] {
            assert!(is_dropped_symbol(word), "{word}");
        }
        assert!(dropped_symbol_regex(r"\bBash\b"));
        assert!(dropped_symbol_regex(r"\bRead\b"));
    }

    #[test]
    fn a_distinctive_symbol_or_host_stays() {
        assert!(!is_dropped_symbol("tundrahorn_fan_init"));
        assert!(!is_dropped_symbol("TDH-4471"));
        assert!(!is_dropped_symbol("Exempla"));
        assert!(!is_dropped_symbol("zephyrmarkerqq"));
        assert!(!dropped_symbol_regex(r"TDH\-\d+"));
        assert!(is_dropped_host("read.bash"));
        assert!(is_dropped_host("string.type"));
        assert!(is_dropped_host("Read"));
        assert!(!is_dropped_host("db.tundrahorn.example"));
        assert!(!is_dropped_host("h10.example"));
        assert!(!is_dropped_host("box.example"));
        assert!(!is_dropped_host("exempla.test"));
        assert!(dropped_host_regex(r"read\.bash"));
        assert!(!dropped_host_regex(r"db\.tundrahorn\.example"));
    }
}
