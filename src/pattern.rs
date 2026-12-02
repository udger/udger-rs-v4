//! Compiles the delimited PCRE patterns stored in the data file (`/body/flags`)
//! with PCRE2 and provides the match semantics the parser relies on.

use pcre2::bytes::{Captures, Regex, RegexBuilder};

/// Compiles a delimited pattern. Returns `None` for an invalid pattern
/// (bad delimiter, unknown modifier, invalid regex).
pub fn compile(pattern: &str) -> Option<Regex> {
    let p = pattern.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let delim = p.chars().next()?;
    if delim.is_ascii_alphanumeric() || delim == '\\' || delim == '\0' {
        return None;
    }
    let close = match delim {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '<' => Some('>'),
        _ => None,
    };
    let rest = &p[delim.len_utf8()..];
    let end = find_end(rest, delim, close)?;
    let body = &rest[..end];
    let flags = &rest[end + close.unwrap_or(delim).len_utf8()..];

    let mut builder = RegexBuilder::new();
    builder.jit_if_available(true);
    let mut prefix = String::new();
    let mut anchored = false;
    let mut extended = false;
    for c in flags.chars() {
        match c {
            'i' => {
                builder.caseless(true);
            }
            'm' => {
                builder.multi_line(true);
            }
            's' => {
                builder.dotall(true);
            }
            'x' => {
                builder.extended(true);
                extended = true;
            }
            'u' => {
                builder.utf(true).ucp(true);
            }
            'U' => prefix.push_str("(?U)"),
            'J' => prefix.push_str("(?J)"),
            'n' => prefix.push_str("(?n)"),
            'A' => anchored = true,
            // 'D' (dollar end only) has no inline equivalent and is ignored;
            // 'S' and 'X' are no-ops.
            'D' | 'S' | 'X' | ' ' | '\n' | '\r' => {}
            _ => return None,
        }
    }

    let full = if anchored {
        // \G at offset 0 == match anchored at the subject start.
        let nl = if extended { "\n" } else { "" };
        format!("{prefix}\\G(?:{body}{nl})")
    } else {
        format!("{prefix}{body}")
    };
    builder.build(&full).ok()
}

/// Finds the closing delimiter (skipping escaped chars; tracks nesting for bracket delimiters).
fn find_end(s: &str, open: char, close: Option<char>) -> Option<usize> {
    let mut depth = 1usize;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        match close {
            None if c == open => return Some(i),
            None => {}
            Some(cl) if c == cl => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            Some(_) if c == open => depth += 1,
            Some(_) => {}
        }
    }
    None
}

/// Capture group 1: an unmatched group 1 counts as `""` when a later group
/// matched, and as absent when no later group matched.
fn group1(caps: &Captures<'_>) -> Option<String> {
    if let Some(m) = caps.get(1) {
        return Some(String::from_utf8_lossy(m.as_bytes()).into_owned());
    }
    if (2..caps.len()).any(|i| caps.get(i).is_some()) {
        Some(String::new())
    } else {
        None
    }
}

/// Runs the regex. `None` = no match (or match error); `Some(g1)` = match,
/// where `g1` is capture group 1 if present.
pub fn match_group1(re: &Regex, subject: &[u8]) -> Option<Option<String>> {
    match re.captures(subject) {
        Ok(Some(caps)) => Some(group1(&caps)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, s: &str) -> Option<Option<String>> {
        match_group1(&compile(p).expect("compile"), s.as_bytes())
    }

    #[test]
    fn flags_and_delimiters() {
        assert!(m("/chrome/i", "Mozilla Chrome/104").is_some());
        assert!(m("/chrome/", "Mozilla Chrome/104").is_none());
        assert!(m("#a.b#s", "a\nb").is_some());
        assert!(m("{a(b)}", "ab").is_some());
        assert!(m("/a\\/b/", "a/b").is_some());
        assert!(m("/b/A", "ab").is_none());
        assert!(m("/a/A", "ab").is_some());
    }

    #[test]
    fn invalid_patterns() {
        assert!(compile("abc").is_none());
        assert!(compile("/abc").is_none());
        assert!(compile("/abc/q").is_none());
        assert!(compile("/(abc/").is_none());
    }

    #[test]
    fn group1_semantics() {
        assert_eq!(
            m("/Chrome\\/([0-9.]+)/", "Chrome/104.0.1"),
            Some(Some("104.0.1".into()))
        );
        assert_eq!(m("/a(b)?/", "a"), Some(None));
        assert_eq!(m("/(a)?(b)/", "b"), Some(Some(String::new())));
        assert_eq!(m("/x/", "x"), Some(None));
    }
}
