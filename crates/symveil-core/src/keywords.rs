//! A plain keyword list. One term per line.
//!
//! A term matches as a whole word: `[A-Za-z0-9_]` on either side keeps it
//! from firing. The match is exact, including spaces inside a phrase.
//! Case follows the file and the config flag. Longer terms win when two
//! matches overlap. The terms are not printed by `check`.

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
}

impl KeywordMasker {
    pub fn new(terms: &[String], ignore_case: bool) -> Self {
        let mut terms: Vec<Vec<char>> = terms
            .iter()
            .filter(|term| !term.is_empty())
            .map(|term| term.chars().collect())
            .collect();
        terms.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
        terms.dedup();
        Self { terms, ignore_case }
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
            let mut index = 0;
            while index < chars.len() {
                if !boundary_before(&chars, index)
                    || !starts_here(&chars, index, term, self.ignore_case)
                {
                    index += 1;
                    continue;
                }
                let end = index + term.len();
                if boundary_after(&chars, end) {
                    let start_byte = chars[index].0;
                    let end_byte = chars.get(end).map(|(byte, _)| *byte).unwrap_or(text.len());
                    out.push(Candidate {
                        start: start_byte,
                        end: end_byte,
                        category: Category::Identifier,
                        rule: Some("keyword".to_string()),
                        priority: PRI_PATTERN,
                        boundary: Boundary::None,
                    });
                    index = end;
                } else {
                    index += 1;
                }
            }
        }
        out
    }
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
}
