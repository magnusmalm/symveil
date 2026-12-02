//! A plain keyword list. One term per line.
//!
//! A term matches as a whole word: `[A-Za-z0-9_]` on either side keeps it
//! from firing. The strict collector follows the file's case. The engine
//! uses [`KeywordMasker::concealing`], which also folds case, a short
//! inflection, one newline inside the term, and `_` or camelCase edges on
//! a term of five or more characters. Longer terms win when two matches
//! overlap. The terms are not printed by `check`.

use crate::category::Category;
use crate::masker::{Boundary, Candidate, Masker, PRI_PATTERN};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeywordList {
    pub terms: Vec<String>,
    pub ignore_case: bool,
}

/// `#` starts a comment. `# ignore-case` or `# case-insensitive` turns the
/// match case-insensitive. Blank lines are skipped. The error does not quote
/// a line.
pub fn parse(text: &str) -> Result<KeywordList, &'static str> {
    let mut terms = Vec::new();
    let mut ignore_case = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let flag = comment.trim();
            if flag.eq_ignore_ascii_case("ignore-case")
                || flag.eq_ignore_ascii_case("case-insensitive")
            {
                ignore_case = true;
            }
            continue;
        }
        if line.chars().count() > 512 {
            return Err("a keyword is longer than 512 characters");
        }
        if !terms.iter().any(|have: &String| have == line) {
            terms.push(line.to_string());
        }
    }
    terms.sort_by(|left, right| {
        right
            .chars()
            .count()
            .cmp(&left.chars().count())
            .then(right.len().cmp(&left.len()))
            .then(left.cmp(right))
    });
    Ok(KeywordList { terms, ignore_case })
}

pub struct KeywordMasker {
    terms: Vec<Vec<char>>,
    ignore_case: bool,
    /// Case folding, a short inflection, a newline inside the term, and
    /// `_` or camelCase edges on a term of five or more characters.
    widen: bool,
}

impl KeywordMasker {
    pub fn new(terms: &[String], ignore_case: bool) -> Self {
        Self::build(terms, ignore_case, false)
    }

    /// Free-text concealment. Case is folded even when the file has no
    /// `# ignore-case` line, so a different capitalization cannot reach
    /// the model and come back inside signed thinking.
    pub fn concealing(terms: &[String]) -> Self {
        Self::build(terms, true, true)
    }

    fn build(terms: &[String], ignore_case: bool, widen: bool) -> Self {
        let mut terms: Vec<Vec<char>> = terms
            .iter()
            .filter(|term| !term.is_empty())
            .map(|term| term.chars().collect())
            .collect();
        terms.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
        terms.dedup();
        Self {
            terms,
            ignore_case,
            widen,
        }
    }
}

impl Masker for KeywordMasker {
    fn name(&self) -> &'static str {
        "keywords"
    }

    fn collect(&self, text: &str) -> Vec<Candidate> {
        if self.terms.is_empty() {
            return Vec::new();
        }
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        let mut out = Vec::new();
        for term in &self.terms {
            if self.widen {
                collect_wide(&chars, text, term, &mut out);
            } else {
                collect_strict(&chars, text, term, self.ignore_case, &mut out);
            }
        }
        out
    }
}

fn push_hit(
    chars: &[(usize, char)],
    text: &str,
    start: usize,
    end: usize,
    out: &mut Vec<Candidate>,
) {
    let start_byte = chars[start].0;
    let end_byte = chars.get(end).map(|(byte, _)| *byte).unwrap_or(text.len());
    out.push(Candidate {
        start: start_byte,
        end: end_byte,
        category: Category::Identifier,
        rule: Some("keyword".to_string()),
        priority: PRI_PATTERN,
        boundary: Boundary::None,
    });
}

fn collect_strict(
    chars: &[(usize, char)],
    text: &str,
    term: &[char],
    ignore_case: bool,
    out: &mut Vec<Candidate>,
) {
    let mut index = 0;
    while index < chars.len() {
        if !boundary_before(chars, index) || !starts_here(chars, index, term, ignore_case) {
            index += 1;
            continue;
        }
        let end = index + term.len();
        if boundary_after(chars, end) {
            push_hit(chars, text, index, end, out);
            index = end;
        } else {
            index += 1;
        }
    }
}

fn collect_wide(chars: &[(usize, char)], text: &str, term: &[char], out: &mut Vec<Candidate>) {
    if term.is_empty() {
        return;
    }
    let mut index = 0;
    while index < chars.len() {
        let Some(end) = match_wide(chars, index, term) else {
            index += 1;
            continue;
        };
        // A newline inside the term still leaves `qvarks` as `@@sv@@s` unless
        // the suffix is part of the hit.
        let end = extend_inflection(chars, end, term).unwrap_or(end);
        let first = chars[index].1;
        if !wide_before(chars, index, term.len(), first) || !wide_after(chars, end, term.len()) {
            index += 1;
            continue;
        }
        push_hit(chars, text, index, end, out);
        index = end.max(index + 1);
    }
}

/// Longest-first English suffixes. The extra letters are part of the hit so
/// the model does not see `@@sv@@s` and recover the word.
fn extend_inflection(chars: &[(usize, char)], end: usize, term: &[char]) -> Option<usize> {
    if term.iter().any(|ch| ch.is_whitespace()) {
        return None;
    }
    const SUFFIXES: &[&str] = &["ers", "ing", "es", "ed", "er", "s"];
    for suffix in SUFFIXES {
        let Some(extended) = take_suffix(chars, end, suffix) else {
            continue;
        };
        if wide_after(chars, extended, term.len()) {
            return Some(extended);
        }
    }
    None
}

fn take_suffix(chars: &[(usize, char)], end: usize, suffix: &str) -> Option<usize> {
    let suffix: Vec<char> = suffix.chars().collect();
    let mut cursor = skip_breaks(chars, end);
    if cursor + suffix.len() > chars.len() {
        return None;
    }
    for want in &suffix {
        if !same_char(*want, chars[cursor].1, true) {
            return None;
        }
        cursor += 1;
    }
    Some(cursor)
}

/// Match `term` at `index`. Newlines between the letters still count, so a
/// word broken across lines or text blocks is one hit.
fn match_wide(chars: &[(usize, char)], index: usize, term: &[char]) -> Option<usize> {
    let mut term_index = 0;
    let mut cursor = index;
    while term_index < term.len() {
        if cursor >= chars.len() {
            return None;
        }
        if same_char(term[term_index], chars[cursor].1, true) {
            term_index += 1;
            cursor += 1;
            continue;
        }
        if term_index > 0 && is_break(chars, cursor) {
            cursor += break_len(chars, cursor);
            continue;
        }
        return None;
    }
    Some(cursor)
}

fn skip_breaks(chars: &[(usize, char)], mut index: usize) -> usize {
    while is_break(chars, index) {
        index += break_len(chars, index);
    }
    index
}

fn is_break(chars: &[(usize, char)], index: usize) -> bool {
    matches!(chars.get(index).map(|(_, ch)| *ch), Some('\n' | '\r'))
}

fn break_len(chars: &[(usize, char)], index: usize) -> usize {
    if chars.get(index).is_some_and(|(_, ch)| *ch == '\r')
        && chars.get(index + 1).is_some_and(|(_, ch)| *ch == '\n')
    {
        2
    } else {
        1
    }
}

fn wide_before(chars: &[(usize, char)], index: usize, term_len: usize, first: char) -> bool {
    if index == 0 {
        return true;
    }
    let prev = chars[index - 1].1;
    if !is_word_char(prev) {
        return true;
    }
    if term_len < 5 {
        return false;
    }
    if prev == '_' {
        return true;
    }
    prev.is_lowercase() && first.is_uppercase()
}

fn wide_after(chars: &[(usize, char)], index: usize, term_len: usize) -> bool {
    if index >= chars.len() {
        return true;
    }
    let next = chars[index].1;
    if !is_word_char(next) {
        return true;
    }
    if term_len < 5 {
        return false;
    }
    next == '_' || next.is_uppercase()
}

fn starts_here(chars: &[(usize, char)], index: usize, term: &[char], ignore_case: bool) -> bool {
    if index + term.len() > chars.len() {
        return false;
    }
    term.iter()
        .zip(chars[index..].iter())
        .all(|(want, (_, have))| same_char(*want, *have, ignore_case))
}

fn same_char(want: char, have: char, ignore_case: bool) -> bool {
    if want == have {
        return true;
    }
    if !ignore_case {
        return false;
    }
    let mut want_lower = want.to_lowercase();
    let mut have_lower = have.to_lowercase();
    match (want_lower.next(), have_lower.next()) {
        (Some(left), Some(right)) if want_lower.next().is_none() && have_lower.next().is_none() => {
            left == right
        }
        _ => false,
    }
}

fn boundary_before(chars: &[(usize, char)], index: usize) -> bool {
    index == 0 || !is_word_char(chars[index - 1].1)
}

fn boundary_after(chars: &[(usize, char)], index: usize) -> bool {
    index >= chars.len() || !is_word_char(chars[index].1)
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

#[cfg(test)]
mod tests {
    use super::{parse, KeywordMasker};
    use crate::masker::Masker;

    #[test]
    fn comments_and_the_case_flag_do_not_become_terms() {
        let list =
            parse("# comment\n\n# ignore-case\nzephyrmarker\nblue widget\nzephyrmarker\n").unwrap();
        assert!(list.ignore_case);
        assert_eq!(list.terms.len(), 2);
        assert!(list.terms.iter().any(|term| term == "blue widget"));
        assert!(list.terms.iter().any(|term| term == "zephyrmarker"));
    }

    #[test]
    fn a_plain_word_does_not_match_inside_a_longer_identifier() {
        let masker = KeywordMasker::new(&["adaptive".into(), "tool".into()], false);
        let text = "Adaptive adaptive_mode tool_use tool";
        let hits = masker.collect(text);
        let matched: Vec<&str> = hits.iter().map(|hit| &text[hit.start..hit.end]).collect();
        assert_eq!(matched, vec!["tool"]);
        let folded = KeywordMasker::new(&["adaptive".into()], true);
        let folded_hits = folded.collect("see Adaptive");
        assert_eq!(folded_hits.len(), 1);
        assert_eq!(
            &"see Adaptive"[folded_hits[0].start..folded_hits[0].end],
            "Adaptive"
        );
    }

    #[test]
    fn concealing_matches_case_inflection_identifier_edges_and_a_newline() {
        let masker = KeywordMasker::concealing(&["qvark".into()]);
        let text = "Qvark qvarks qvark_init getQvark see qv\narks myqvark tool_use";
        let hits = masker.collect(text);
        let matched: Vec<&str> = hits.iter().map(|hit| &text[hit.start..hit.end]).collect();
        assert_eq!(
            matched,
            vec!["Qvark", "qvarks", "qvark", "Qvark", "qv\narks"]
        );
        assert!(!matched.iter().any(|hit| hit.contains("myqvark")));
        let short = KeywordMasker::concealing(&["tool".into()]);
        let glued = short.collect("tool_use tool");
        let short_hits: Vec<&str> = glued
            .iter()
            .map(|hit| &"tool_use tool"[hit.start..hit.end])
            .collect();
        assert_eq!(short_hits, vec!["tool"]);
    }
}
