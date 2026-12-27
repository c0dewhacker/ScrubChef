//! Finds sensitive values in text. Every detector returns byte ranges and leaves the decision
//! about what replaces them to the engine.

use regex::Regex;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

pub type Span = (usize, usize);

// Static regex compilation — paid once, not on every pipeline run.
fn compile(name: &str, pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("{name}: {e}"))
}

pub static RE_EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_EMAIL",
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    )
});
pub static RE_IPV4: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_IPV4",
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
    )
});
// Undelimited 12-character hex is deliberately excluded: it matches fragments of SHA hashes.
pub static RE_MAC: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_MAC", r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"));
static RE_HOSTNAME: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_HOSTNAME",
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
    )
});
pub static RE_JWT: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_JWT",
        r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
    )
});
pub static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_UUID",
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    )
});
// Any scheme, because connection strings such as postgres://user:pass@host carry credentials.
pub static RE_URL: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_URL", r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s<>"']+"#));
// No trailing \b: there is no word boundary after `=`, so requiring one left the padding behind.
pub static RE_BASE64: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_BASE64", r"\b[A-Za-z0-9+/]{20,}={0,2}"));
pub static RE_OAUTH: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_OAUTH", r"(?i)\bya29\.[a-zA-Z0-9_-]{50,}"));
// The name is captured, so the marker before it stays in place. The path form accepts both
// slash directions, and repeats of them, to cover macOS, Windows and escaped Windows paths.
pub static RE_USERNAME: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_USERNAME",
        r"(?i)(?:user(?:name)?=|[/\\](?:home|users)[/\\]+)([\w-](?:[\w.-]*[\w-])?)|@([\w-][\w.-]*[\w-])",
    )
});
static RE_SSN: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_SSN", r"\b(\d{3})[-\s]?(\d{2})[-\s]?(\d{4})\b"));

fn char_before(text: &str, pos: usize) -> Option<char> {
    text[..pos].chars().next_back()
}

fn char_after(text: &str, pos: usize) -> Option<char> {
    text[pos..].chars().next()
}

fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

fn is_alphanumeric(c: Option<char>) -> bool {
    c.is_some_and(char::is_alphanumeric)
}

pub fn whole_matches(text: &str, regex: &Regex) -> Vec<Span> {
    regex
        .find_iter(text)
        .map(|m| (m.start(), m.end()))
        .collect()
}

/// Ranges of the first capture group that took part in each match.
pub fn captured_matches(text: &str, regex: &Regex) -> Vec<Span> {
    regex
        .captures_iter(text)
        .filter_map(|caps| caps.iter().skip(1).flatten().next())
        .map(|m| (m.start(), m.end()))
        .collect()
}

// --- IPv6 ---

/// A run of characters that can appear in an IPv6 address, with at least two colons.
static RE_IPV6_RUN: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_IPV6_RUN", r"[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*"));
/// Longest textual form: six full groups and an embedded IPv4 address.
const MAX_IPV6_LEN: usize = 45;
/// An address has 8 groups; one more allows for a port. Longer runs without `::` are
/// certificate fingerprints and similar.
const MAX_IPV6_GROUPS: usize = 9;

/// Finds IPv6 addresses by parsing candidates instead of describing every compressed form in a
/// regex. Alternation takes the first branch that matches, not the longest, so a regex stopped
/// at the `::` and left the rest of the address in the output.
pub fn find_ipv6(text: &str) -> Vec<Span> {
    let mut found = Vec::new();
    for run in RE_IPV6_RUN.find_iter(text) {
        let value = run.as_str();
        if !value.contains("::") && value.split(':').count() > MAX_IPV6_GROUPS {
            continue;
        }
        let bytes = value.as_bytes();
        let ends_cleanly = !is_word(char_after(text, run.end()));
        let mut start = 0;
        while start < value.len() {
            let can_start = if start == 0 {
                !is_word(char_before(text, run.start()))
            } else {
                bytes[start - 1] == b':'
            };
            let end = can_start
                .then(|| {
                    (start + 2..=value.len().min(start + MAX_IPV6_LEN))
                        .rev()
                        .filter(|&end| {
                            if end == value.len() {
                                ends_cleanly
                            } else {
                                matches!(bytes[end], b':' | b'.')
                            }
                        })
                        .find(|&end| {
                            let candidate = &value[start..end];
                            // A bare `::` is far more often a scope operator than an address.
                            candidate != "::" && candidate.parse::<Ipv6Addr>().is_ok()
                        })
                })
                .flatten();
            match end {
                Some(end) => {
                    found.push((run.start() + start, run.start() + end));
                    start = end;
                }
                None => start += 1,
            }
        }
    }
    found
}

// --- Payment cards ---

static RE_DIGIT_RUN: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_DIGIT_RUN", r"[0-9]+(?:(?:[^\S\r\n]|-)[0-9]+)*"));

/// How issuers print card numbers: 16 and 19 digits in fours, Amex 4-6-5, Diners 4-6-4.
const CARD_GROUPINGS: [&[usize]; 4] = [&[4, 4, 4, 4, 3], &[4, 4, 4, 4], &[4, 6, 5], &[4, 6, 4]];

pub fn luhn_check(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let v = d * 2;
                if v > 9 { v - 9 } else { v }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Finds Luhn-valid card numbers inside runs of digit groups.
///
/// The whole run cannot be tested at once: a card is often followed by its expiry or CVV, and
/// those extra digits make the checksum fail. Only recognised groupings are tried in the middle
/// of a run, because trying every window would flag about one in ten rows of plain numbers.
pub fn find_cards(text: &str) -> Vec<Span> {
    let mut found = Vec::new();
    for run in RE_DIGIT_RUN.find_iter(text) {
        if is_alphanumeric(char_before(text, run.start())) {
            continue;
        }
        let mut groups: Vec<Span> = Vec::new();
        let mut offset = run.start();
        for group in run.as_str().split(|c: char| !c.is_ascii_digit()) {
            groups.push((offset, offset + group.len()));
            offset += group.len();
            offset += char_after(text, offset).map_or(0, char::len_utf8);
        }
        // A letter straight after the last group means that group is an identifier.
        if is_alphanumeric(char_after(text, run.end())) {
            groups.pop();
        }

        let is_card = |start: usize, len: usize| {
            groups
                .get(start..start + len)
                .is_some_and(|g| luhn_check(&text[g[0].0..g[len - 1].1]))
        };
        let mut i = 0;
        while i < groups.len() {
            let grouped =
                CARD_GROUPINGS
                    .iter()
                    .map(|shape| shape.len())
                    .zip(CARD_GROUPINGS.iter().map(|shape| {
                        groups[i..].len() >= shape.len()
                            && shape
                                .iter()
                                .zip(&groups[i..])
                                .all(|(want, (s, e))| *want == e - s)
                    }));
            let mut len = grouped
                .filter(|(_, fits)| *fits)
                .map(|(len, _)| len)
                .find(|&len| is_card(i, len))
                .or_else(|| is_card(i, 1).then_some(1));
            // Unusual spacing is only accepted from the start of the run.
            if len.is_none() && i == 0 && groups[0].1 - groups[0].0 >= 4 {
                len = (2..=groups.len().min(19))
                    .rev()
                    .find(|&len| is_card(0, len));
            }
            match len {
                Some(len) => {
                    found.push((groups[i].0, groups[i + len - 1].1));
                    i += len;
                }
                None => i += 1,
            }
        }
    }
    found
}

// --- API keys ---

/// Published formats that identify a credential on their own.
static RE_API_KEY_VENDOR: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_API_KEY_VENDOR",
        concat!(
            r"\b(?:",
            r"(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            r"|gh[opsur]_[A-Za-z0-9]{30,}",
            r"|github_pat_[A-Za-z0-9_]{22,}",
            r"|glpat-[A-Za-z0-9_-]{20,}",
            r"|AIza[A-Za-z0-9_-]{30,}",
            r"|xox[abeoprs]-[A-Za-z0-9-]{10,}",
            r"|npm_[A-Za-z0-9]{36}",
            r"|hf_[A-Za-z0-9]{30,}",
            r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
            r")",
        ),
    )
});
static RE_API_KEY_PREFIXED: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_API_KEY_PREFIXED",
        r"\b(?:sk|pk|rk|api|token|key|secret)[-_]([A-Za-z0-9_-]+)",
    )
});
/// A credential recognised by the name it is assigned to, as in `api_key=…` or
/// `"clientSecret": "…"`.
static RE_API_KEY_ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_API_KEY_ASSIGNED",
        concat!(
            r"(?i)(?:api[-_]?key|access[-_]?key(?:[-_]?id)?|secret[-_]?key",
            r"|client[-_]?secret|(?:auth|access)[-_]?token)",
            r#"\\*["']?[ \t]*[:=][ \t]*\\*["']?([A-Za-z0-9_./+=-]{16,})"#,
        ),
    )
});

/// Whether the part after a key's prefix looks random rather than like an identifier.
///
/// Real keys contain `-` and `_` anywhere, so the separators cannot delimit the random part.
/// Ordinary snake_case names such as `secret_manager_configuration_value` have neither a
/// 20-character segment nor mixed case with digits.
fn looks_random(body: &str) -> bool {
    let has = |test: fn(&char) -> bool| body.chars().any(|c| test(&c));
    body.split(['-', '_']).any(|segment| segment.len() >= 20)
        || (body.len() >= 32
            && has(char::is_ascii_digit)
            && has(char::is_ascii_uppercase)
            && has(char::is_ascii_lowercase))
}

/// Finds API keys. With a `prefix`, only keys that start with it are returned.
pub fn find_api_keys(text: &str, prefix: Option<&str>) -> Vec<Span> {
    let random_body = |regex: &Regex, accept: &dyn Fn(&str) -> bool| -> Vec<Span> {
        regex
            .captures_iter(text)
            .filter(|caps| accept(&caps[1]))
            .filter_map(|caps| caps.get(0))
            .map(|m| (m.start(), m.end()))
            .collect()
    };

    if let Some(prefix) = prefix {
        let boundary = if is_word(prefix.chars().next()) {
            r"\b"
        } else {
            ""
        };
        let pattern = format!(r"{boundary}{}([A-Za-z0-9_-]+)", regex::escape(prefix));
        // Only a prefix beyond the regex size limit can fail to compile, and nothing matches it.
        return Regex::new(&pattern)
            .map(|regex| {
                random_body(&regex, &|body| {
                    looks_random(body)
                        || (body.len() >= 16 && body.bytes().any(|b| b.is_ascii_digit()))
                })
            })
            .unwrap_or_default();
    }

    let mut found = whole_matches(text, &RE_API_KEY_VENDOR);
    found.extend(random_body(&RE_API_KEY_PREFIXED, &looks_random));
    found.extend(captured_matches(text, &RE_API_KEY_ASSIGNED));
    found
}

// --- Phone numbers ---

static RE_PHONE_INTERNATIONAL: LazyLock<Regex> =
    LazyLock::new(|| compile("RE_PHONE_INTERNATIONAL", r"\+[1-9][0-9 \t.()-]{6,}[0-9]"));
/// North American numbers, then national numbers written with a leading zero.
static RE_PHONE_NATIONAL: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        "RE_PHONE_NATIONAL",
        concat!(
            r"(?:1[ \t.-]?)?(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})[ \t.-]?[0-9]{3}[ \t.-]?[0-9]{4}",
            r"|\(?0[1-9][0-9]{1,3}\)?[ \t-]?[0-9]{3,4}[ \t-]?[0-9]{3,4}",
        ),
    )
});
const MIN_PHONE_DIGITS: usize = 8;
/// The E.164 limit.
const MAX_PHONE_DIGITS: usize = 15;

pub fn find_phones(text: &str) -> Vec<Span> {
    let mut found: Vec<Span> = Vec::new();

    for m in RE_PHONE_INTERNATIONAL.find_iter(text) {
        // Digits that follow the number after a space are swept into the match. Cut back to the
        // last whole group that keeps it within the limit, so the number itself is not lost.
        let mut digits = 0;
        let mut end = None;
        let mut chars = m.as_str().char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if !c.is_ascii_digit() {
                continue;
            }
            digits += 1;
            if digits > MAX_PHONE_DIGITS {
                break;
            }
            if !chars.peek().is_some_and(|(_, next)| next.is_ascii_digit()) {
                end = (digits >= MIN_PHONE_DIGITS).then_some(m.start() + i + 1);
            }
        }
        if let Some(end) = end {
            found.push((m.start(), end));
        }
    }

    // A rejected match can overlap a real number, so resume just past its start rather than
    // past its end as `find_iter` would.
    let mut from = 0;
    while let Some(m) = RE_PHONE_NATIONAL.find_at(text, from) {
        let digits = m.as_str().bytes().filter(u8::is_ascii_digit).count();
        let is_national = !is_word(char_before(text, m.start()))
            && !is_word(char_after(text, m.end()))
            && digits >= 10;
        if is_national {
            found.push((m.start(), m.end()));
            from = m.end();
        } else {
            from = m.start() + 1; // every match starts with an ASCII character
        }
    }
    found
}

// --- SSN ---

/// Skips the ranges the SSA never issues: area 000, 666 or 900-999, group 00, serial 0000.
pub fn find_ssns(text: &str) -> Vec<Span> {
    RE_SSN
        .captures_iter(text)
        .filter(|caps| {
            let (area, group, serial) = (&caps[1], &caps[2], &caps[3]);
            !matches!(area, "000" | "666")
                && !area.starts_with('9')
                && group != "00"
                && serial != "0000"
        })
        .filter_map(|caps| caps.get(0))
        .map(|m| (m.start(), m.end()))
        .collect()
}

// --- Hostnames ---

/// File extensions that are not top-level domains, so `name.ext` cannot be a public host.
const FILE_EXTENSIONS: &[&str] = &[
    "bak", "bat", "bmp", "cfg", "class", "conf", "cpp", "css", "csv", "dll", "doc", "docx", "exe",
    "gif", "go", "gz", "htm", "html", "ini", "jar", "java", "jpeg", "jpg", "js", "json", "jsx",
    "lock", "log", "pdf", "php", "png", "rb", "sql", "svg", "tar", "tmp", "toml", "ts", "tsx",
    "txt", "wasm", "xls", "xlsx", "xml", "yaml", "yml",
];
/// Extensions that are also country domains. These count as files only with a usual file name,
/// because hiding a real host from the redactor is worse than redacting a file name.
const AMBIGUOUS_EXTENSIONS: &[&str] = &["md", "pl", "py", "rs", "sh"];
const COMMON_FILE_STEMS: &[&str] = &[
    "build",
    "changelog",
    "config",
    "index",
    "install",
    "lib",
    "license",
    "main",
    "mod",
    "readme",
    "run",
    "setup",
    "test",
    "tests",
    "utils",
];

fn is_file_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    let Some((stem, extension)) = lower.rsplit_once('.') else {
        return false;
    };
    FILE_EXTENSIONS.contains(&extension)
        || (AMBIGUOUS_EXTENSIONS.contains(&extension) && COMMON_FILE_STEMS.contains(&stem))
}

pub fn find_hostnames(text: &str) -> Vec<Span> {
    RE_HOSTNAME
        .find_iter(text)
        .filter(|m| {
            let before = &text[..m.start()];
            before.ends_with("://") || before.ends_with('@') || !is_file_name(m.as_str())
        })
        .map(|m| (m.start(), m.end()))
        .collect()
}

// --- Named targets ---

/// Finds values by the name in front of them. `pattern` must capture the value.
pub fn find_named(text: &str, pattern: &str) -> Result<Vec<Span>, regex::Error> {
    Ok(captured_matches(text, &Regex::new(pattern)?))
}

// --- JSON values ---

/// Finds the values of the given JSON keys. `names` is a regex alternation of escaped key names.
///
/// The input is usually a log line that merely contains JSON, so the value is found by scanning
/// from the key instead of parsing a document. JSON embedded in a JSON string is handled too:
/// there every quote carries backslashes, and their count gives the nesting level.
pub fn find_json_values(text: &str, names: &str) -> Result<Vec<Span>, regex::Error> {
    let key = Regex::new(&format!(r#"(?i)(\\*)"(?:{names})(\\*)"\s*:"#))?;
    // One pass over the text per nesting level, made only when a container is found there.
    let mut ends_by_level: HashMap<usize, HashMap<usize, usize>> = HashMap::new();
    Ok(key
        .captures_iter(text)
        .filter(|caps| caps[1].len() == caps[2].len())
        .filter_map(|caps| {
            let level = caps[1].len();
            scan_json_value(text, caps.get(0)?.end(), level, |start| {
                ends_by_level
                    .entry(level)
                    .or_insert_with(|| container_ends(text, level))
                    .get(&start)
                    .copied()
            })
        })
        .collect())
}

enum Quote {
    /// Opens or closes a string at the level being scanned.
    Delimiter,
    /// Part of a string's content.
    Escaped,
    /// Ends the enclosing string, so the embedded JSON stops here.
    Outer,
}

/// Classifies a quote preceded by `backslashes`, where delimiters at this level carry `level`
/// of them. Each further escape adds `level + 1`, and pairs of escapes cancel out.
fn classify_quote(backslashes: usize, level: usize) -> Quote {
    if backslashes < level {
        Quote::Outer
    } else if ((backslashes - level) / (level + 1)).is_multiple_of(2) {
        Quote::Delimiter
    } else {
        Quote::Escaped
    }
}

fn end_of_line(text: &str, from: usize) -> usize {
    text[from..]
        .find(['\r', '\n'])
        .map_or(text.len(), |i| from + i)
}

/// Byte range of the JSON value at or after `from`. For a string this is the part inside the
/// quotes, so the surrounding JSON stays parseable.
///
/// A value that is cut off is returned up to the point where it can no longer continue: logs
/// truncate long lines, and the start of a secret is still a secret.
fn scan_json_value(
    text: &str,
    from: usize,
    level: usize,
    container_end: impl FnOnce(usize) -> Option<usize>,
) -> Option<Span> {
    let bytes = text.as_bytes();
    let start = from + text[from..].find(|c: char| !c.is_whitespace())?;

    let quote_at = start + bytes[start..].iter().take_while(|b| **b == b'\\').count();
    if quote_at - start == level && bytes.get(quote_at) == Some(&b'"') {
        let inner = quote_at + 1;
        return Some((inner, scan_json_string(text, inner, level)));
    }
    if matches!(bytes[start], b'{' | b'[') {
        let end = container_end(start).unwrap_or_else(|| cut_off_container_end(text, start));
        return Some((start, end));
    }

    // Number, true, false, null, or any bare token: run to the first delimiter.
    let rest = &text[start..];
    let len = rest
        .find(|c| {
            matches!(c, ',' | '}' | ']' | '\n' | '\r') || (level > 0 && matches!(c, '\\' | '"'))
        })
        .unwrap_or(rest.len());
    // Trimmed as text, not bytes: a byte-wise check mistook the last byte of letters such as
    // `à` for a space and cut the character in half.
    let len = rest[..len].trim_end().len();
    (len > 0).then_some((start, start + len))
}

fn scan_json_string(text: &str, inner: usize, level: usize) -> usize {
    let bytes = text.as_bytes();
    let line_end = end_of_line(text, inner);
    let mut backslashes = 0;
    for (i, byte) in bytes.iter().enumerate().skip(inner) {
        match byte {
            b'\\' => {
                backslashes += 1;
                continue;
            }
            b'"' => match classify_quote(backslashes, level) {
                Quote::Escaped => {}
                Quote::Outer => return i - backslashes,
                Quote::Delimiter => {
                    let end = i - level;
                    // A quote on a later line closes this string only if JSON continues after
                    // it. Otherwise this line was cut off and the quote belongs to another one.
                    let continues = || {
                        let after = text[i + 1..].trim_start_matches([' ', '\t']);
                        after.is_empty() || after.starts_with([',', '}', ']', '\r', '\n'])
                    };
                    return if end <= line_end || continues() {
                        end
                    } else {
                        line_end
                    };
                }
            },
            _ => {}
        }
        backslashes = 0;
    }
    line_end
}

/// Maps the start of every `{` and `[` to the end of its container. Those that never close are
/// absent.
///
/// Scanning ahead from each key instead would read the rest of the text once per truncated
/// value, which took a minute on a 2 MB log.
fn container_ends(text: &str, level: usize) -> HashMap<usize, usize> {
    let mut ends = HashMap::new();
    // A cut-off string flips what counts as inside a string from there on, so whether a bracket
    // is structure depends on where reading starts. Each quote swaps between the two possible
    // readings, and every bracket belongs to the one in which it is outside a string.
    let mut open: [Vec<usize>; 2] = [Vec::new(), Vec::new()];
    let mut reading = 0;
    let mut backslashes = 0;
    for (i, byte) in text.bytes().enumerate() {
        match byte {
            b'\\' => {
                backslashes += 1;
                continue;
            }
            b'"' => match classify_quote(backslashes, level) {
                Quote::Escaped => {}
                Quote::Outer => {
                    for start in open.iter_mut().flat_map(|stack| stack.drain(..)) {
                        ends.insert(start, i - backslashes);
                    }
                }
                Quote::Delimiter => reading = 1 - reading,
            },
            b'{' | b'[' => open[reading].push(i),
            b'}' | b']' => {
                if let Some(start) = open[reading].pop() {
                    ends.insert(start, i + 1);
                }
            }
            _ => {}
        }
        backslashes = 0;
    }
    ends
}

/// Where a container that never closes stops. Indented JSON carries on over the following
/// lines, whereas a compact value was cut off at the end of its own line.
fn cut_off_container_end(text: &str, start: usize) -> usize {
    let line_end = end_of_line(text, start);
    if text[start + 1..line_end].trim().is_empty() {
        text.len()
    } else {
        line_end
    }
}
