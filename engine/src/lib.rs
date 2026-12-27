mod detect;

use detect::Span;
use hmac::{Hmac, KeyInit, Mac};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

// Characters of surrounding text kept with each canonical entry for the UI tooltip.
const CONTEXT_WINDOW: usize = 20;
// Distinct contexts stored per canonical value.
const MAX_CONTEXTS: usize = 3;
// Output line numbers stored per canonical value.
const MAX_OUTPUT_LINES: usize = 20;

/// Text in the input that already has the shape of a placeholder.
static RE_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([\p{Alphabetic}\p{N}_]+)>").expect("RE_PLACEHOLDER"));

// --- Helper functions ---

fn floor_char_boundary(text: &str, pos: usize) -> usize {
    let pos = pos.min(text.len());
    (0..=pos)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0)
}

fn ceil_char_boundary(text: &str, pos: usize) -> usize {
    let pos = pos.min(text.len());
    (pos..=text.len())
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(text.len())
}

// Treats n as a Unicode character index, returns the corresponding byte index.
fn char_to_byte_idx(text: &str, n: usize) -> usize {
    text.char_indices()
        .nth(n)
        .map(|(i, _)| i)
        .unwrap_or(text.len())
}

// Repeats mask_char once per *character* of `original`. Using byte length here would emit
// too many mask characters for any non-ASCII value.
//
// `fixed_width` emits exactly that many mask characters instead, so the output does not
// disclose how long the redacted value was. `None` keeps the original length.
fn mask_all(original: &str, mask_char: &str, fixed_width: Option<usize>) -> String {
    mask_char.repeat(fixed_width.unwrap_or_else(|| original.chars().count()))
}

// Masks everything but the last `n` characters. Slicing by byte offset here would panic
// whenever the cut landed inside a multi-byte character.
//
// A value of `n` characters or fewer is masked completely: keeping its last `n` characters
// would show all of it. With `fixed_width`, the masked portion is always that many characters
// wide, so the total length no longer reveals the size of the original value.
fn mask_preserving_last_n(
    original: &str,
    n: usize,
    mask_char: &str,
    fixed_width: Option<usize>,
) -> String {
    let char_count = original.chars().count();
    if char_count <= n {
        return mask_all(original, mask_char, fixed_width);
    }
    let split = char_to_byte_idx(original, char_count - n);
    let mask_width = fixed_width.unwrap_or(char_count - n);
    format!("{}{}", mask_char.repeat(mask_width), &original[split..])
}

fn parse_ipv4(ip: &str) -> Option<u32> {
    let parts: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 || parts.iter().any(|&p| p > 255) {
        return None;
    }
    Some((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3])
}

fn is_in_subnet(ip: &str, cidr: &str) -> bool {
    let (network, prefix) = cidr.split_once('/').unwrap_or((cidr, "32"));
    let prefix_len: u32 = prefix.parse().unwrap_or(32);
    if prefix_len > 32 {
        return false;
    }
    let Some(ip_num) = parse_ipv4(ip) else {
        return false;
    };
    let Some(net_num) = parse_ipv4(network) else {
        return false;
    };
    if prefix_len == 0 {
        return true;
    }
    let mask = !0u32 << (32 - prefix_len);
    (ip_num & mask) == (net_num & mask)
}

/// Byte span covering characters `start_char..end_char` of `slice`, clamped to its length.
/// Returns None when the range falls entirely outside the slice or is empty.
fn span_in(slice: &str, start_char: usize, end_char: usize) -> Option<Span> {
    let char_count = slice.chars().count();
    if start_char >= char_count {
        return None;
    }
    let end_char = end_char.min(char_count);
    if start_char >= end_char {
        return None;
    }
    Some((
        char_to_byte_idx(slice, start_char),
        char_to_byte_idx(slice, end_char),
    ))
}

/// Reads a list setting. The UI sends arrays, but a hand-written recipe may hold the
/// comma-separated string that the form shows.
fn string_list(config: &serde_json::Value, field: &str) -> Vec<String> {
    let clean = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    match config.get(field) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .filter_map(clean)
            .collect(),
        Some(serde_json::Value::String(csv)) => csv.split(',').filter_map(clean).collect(),
        _ => Vec::new(),
    }
}

/// Reads a text setting, treating an empty string as absent.
fn text_setting<'a>(config: &'a serde_json::Value, field: &str) -> Option<&'a str> {
    config
        .get(field)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

// --- Data structures ---

/// What happens to a claimed range of the input.
#[derive(Clone, Debug)]
enum Outcome {
    /// Replaced in the output. `fingerprint` is the key of its canonical entry.
    Redacted {
        replacement: String,
        fingerprint: String,
    },
    /// Kept because of an allowlist or a subnet exclusion. Honouring that across the whole
    /// pipeline is the point of the option.
    Exempt,
}

/// A byte range of the input that a step has decided about, so later steps leave it alone.
#[derive(Clone, Debug)]
struct Claim {
    start: usize,
    end: usize,
    outcome: Outcome,
    /// Token prefix of the step that claimed it, so the UI can say which rule applied.
    rule: String,
}

/// A range of the *output* that was deliberately kept.
#[derive(Serialize, Clone, Debug)]
struct ExemptSpan {
    start: usize,
    end: usize,
    kind: &'static str,
    rule: String,
}

/// What one step found in the input.
#[derive(Default)]
struct Findings {
    /// Ranges to replace.
    hits: Vec<Span>,
    /// Ranges the user configured to keep.
    exempt: Vec<Span>,
}

impl From<Vec<Span>> for Findings {
    fn from(hits: Vec<Span>) -> Self {
        Self {
            hits,
            exempt: Vec::new(),
        }
    }
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Severity {
    /// The step cannot run, so data the user meant to redact is still in the output.
    Error,
    /// The step has no settings yet and does nothing.
    Warning,
}

/// Why an enabled step did not run. Reported instead of passing silently, because an enabled
/// step otherwise suggests that its data is covered.
#[derive(Serialize, Clone, Debug)]
struct StepIssue {
    step_id: String,
    severity: Severity,
    message: String,
}

type Problem = (Severity, String);

fn not_configured(message: &str) -> Problem {
    (Severity::Warning, message.to_string())
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CanonicalEntry {
    pub id: String,
    pub r#type: String,
    pub original: String,
    pub fingerprint: String,
    pub occurrences: usize,
    pub contexts: Vec<String>,
    pub context_before: String,
    pub context_after: String,
    pub method: String,
    /// The distinct texts that stand for this value in the output. Only placeholder mode writes
    /// the id itself, so without this a masked value could not be traced back.
    pub replacements: Vec<String>,
    /// Lines of the output it appears on, from 1, up to `MAX_OUTPUT_LINES`.
    pub output_lines: Vec<usize>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StepConfig {
    pub id: String,
    pub r#type: String,
    pub enabled: bool,
    pub label: Option<String>,
    pub config: serde_json::Value,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PipelineConfig {
    pub version: usize,
    pub steps: Vec<StepConfig>,
}

/// Naming and redaction settings for one detector pass.
struct PassSpec<'a> {
    /// Token prefix, e.g. "EMAIL" — becomes `<EMAIL_1>`.
    type_upper: &'a str,
    /// Canonical type recorded in the map, e.g. "email".
    type_lower: &'a str,
    config: &'a serde_json::Value,
}

/// Canonical type and default token prefix for a step type. None when the type is unknown.
fn step_names(step_type: &str) -> Option<(&'static str, &'static str)> {
    Some(match step_type {
        "email" => ("email", "EMAIL"),
        "regex" => ("regex", "REGEX"),
        "ipv4" => ("ipv4", "IPV4"),
        "ipv6" => ("ipv6", "IPV6"),
        "mac" => ("mac", "MAC"),
        "hostname" => ("hostname", "HOSTNAME"),
        "jwt" => ("jwt", "JWT"),
        "uuid" => ("uuid", "UUID"),
        "phone" => ("phone", "PHONE"),
        "ssn" => ("ssn", "SSN"),
        "credit_card" => ("credit_card", "CC"),
        "api_key" | "apikey" => ("api_key", "APIKEY"),
        "url" => ("url", "URL"),
        "username" => ("username", "USERNAME"),
        "base64" => ("base64", "BASE64"),
        "json_key" | "jsonKey" => ("json_key", "JSON"),
        "query_param" | "queryParam" => ("query_param", "PARAM"),
        "http_header" | "header" => ("http_header", "HEADER"),
        "replace" => ("replace", "REPLACE"),
        "partial_mask" | "partialMask" => ("partial_mask", "MASK"),
        "oauth" => ("oauth", "OAUTH"),
        _ => return None,
    })
}

/// Token prefix for a step: its label if it has one, otherwise the type's default.
fn token_prefix(label: Option<&str>, default: &str) -> String {
    match label.filter(|l| !l.is_empty()) {
        // Cap label length to 64 chars to prevent oversized tokens.
        Some(label) => label
            .chars()
            .take(64)
            .collect::<String>()
            .to_uppercase()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '_' })
            .collect(),
        None => default.to_string(),
    }
}

// --- Step detection ---

/// Runs one step's detector. `canonical_type` comes from `step_names`.
fn find(canonical_type: &str, text: &str, config: &serde_json::Value) -> Result<Findings, Problem> {
    let hits = match canonical_type {
        "email" => return Ok(find_emails(text, config)),
        "ipv4" => return Ok(find_ipv4(text, config)),
        "ipv6" => detect::find_ipv6(text),
        "mac" => detect::whole_matches(text, &detect::RE_MAC),
        "hostname" => detect::find_hostnames(text),
        "jwt" => detect::whole_matches(text, &detect::RE_JWT),
        "uuid" => detect::whole_matches(text, &detect::RE_UUID),
        "phone" => detect::find_phones(text),
        "ssn" => detect::find_ssns(text),
        "credit_card" => detect::find_cards(text),
        "api_key" => detect::find_api_keys(text, text_setting(config, "prefix")),
        "url" => detect::whole_matches(text, &detect::RE_URL),
        // Only the name is replaced; the leading @ / user= / /home/ marker is left in place.
        "username" => detect::captured_matches(text, &detect::RE_USERNAME),
        "base64" => detect::whole_matches(text, &detect::RE_BASE64),
        "oauth" => detect::whole_matches(text, &detect::RE_OAUTH),
        "regex" => {
            let pattern = text_setting(config, "pattern").ok_or_else(|| {
                not_configured("Enter a pattern. Until then this step does nothing.")
            })?;
            detect::whole_matches(text, &Regex::new(pattern).map_err(invalid_pattern)?)
        }
        "replace" => {
            let search = text_setting(config, "search").ok_or_else(|| {
                not_configured("Enter the text to find. Until then this step does nothing.")
            })?;
            text.match_indices(search)
                .map(|(start, found)| (start, start + found.len()))
                .collect()
        }
        "json_key" => {
            let names = names_alternation(config, "keys", "JSON key")?;
            detect::find_json_values(text, &names).map_err(invalid_pattern)?
        }
        "query_param" => {
            let names = names_alternation(config, "names", "URL parameter")?;
            detect::find_named(text, &format!(r"(?i)[?&](?:{names})=([^&\s#]+)"))
                .map_err(invalid_pattern)?
        }
        "http_header" => {
            let names = names_alternation(config, "names", "header")?;
            // Only spaces and tabs may precede the value: `\s*` also crossed the line break
            // after an empty header and redacted the next one.
            detect::find_named(text, &format!(r"(?i)\b(?:{names}):[ \t]*([^\s][^\r\n]*)"))
                .map_err(invalid_pattern)?
        }
        "partial_mask" => find_positions(text, config)?,
        _ => Vec::new(),
    };
    Ok(hits.into())
}

fn invalid_pattern(error: regex::Error) -> Problem {
    let detail = match &error {
        regex::Error::Syntax(report) if report.contains("look-around") => {
            "look-ahead and look-behind are not supported".to_string()
        }
        // The report repeats the pattern with a pointer to the fault; its last line says why.
        regex::Error::Syntax(report) => report
            .lines()
            .last()
            .unwrap_or_default()
            .trim_start_matches("error: ")
            .to_string(),
        _ => "it is too large".to_string(),
    };
    (
        Severity::Error,
        format!("This pattern cannot be used: {detail}. Nothing is redacted by this step."),
    )
}

/// Turns a list of names from config into an escaped regex alternation.
fn names_alternation(
    config: &serde_json::Value,
    field: &str,
    noun: &str,
) -> Result<String, Problem> {
    let names = string_list(config, field);
    if names.is_empty() {
        return Err(not_configured(&format!(
            "Enter at least one {noun}. Until then this step does nothing."
        )));
    }
    Ok(names
        .iter()
        .map(|name| regex::escape(name))
        .collect::<Vec<_>>()
        .join("|"))
}

fn find_emails(text: &str, config: &serde_json::Value) -> Findings {
    let allowed: Vec<String> = string_list(config, "allowedDomains")
        .iter()
        .map(|domain| domain.to_lowercase())
        .collect();
    partition(detect::whole_matches(text, &detect::RE_EMAIL), |(s, e)| {
        let domain = text[s..e]
            .split_once('@')
            .map(|(_, domain)| domain.to_lowercase())
            .unwrap_or_default();
        allowed
            .iter()
            .any(|ad| domain == *ad || domain.ends_with(&format!(".{ad}")))
    })
}

fn find_ipv4(text: &str, config: &serde_json::Value) -> Findings {
    let excluded = string_list(config, "excludeSubnets");
    partition(detect::whole_matches(text, &detect::RE_IPV4), |(s, e)| {
        excluded.iter().any(|cidr| is_in_subnet(&text[s..e], cidr))
    })
}

/// Splits matches into those to redact and those the user asked to keep.
fn partition(matches: Vec<Span>, is_exempt: impl Fn(Span) -> bool) -> Findings {
    let (exempt, hits) = matches.into_iter().partition(|span| is_exempt(*span));
    Findings { hits, exempt }
}

/// Finds a character range by position rather than by pattern.
///
/// `scope` selects what the offsets are relative to:
/// - `"line"` — the range is applied to **every** line, which is what you want for
///   fixed-width columns such as leading timestamps.
/// - `"document"` (default, kept for existing recipes) — one range, counted from the
///   start of the whole input. Only ever masks a single span.
fn find_positions(text: &str, config: &serde_json::Value) -> Result<Vec<Span>, Problem> {
    // Offsets are Unicode character indices, not bytes, to avoid UTF-8 boundary panics.
    let offset = |field: &str| config.get(field).and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let (start_char, end_char) = (offset("start"), offset("end"));
    if start_char >= end_char {
        return Err(not_configured(
            "Set an end offset greater than the start. Until then this step does nothing.",
        ));
    }

    if !matches!(
        text_setting(config, "scope"),
        Some("line" | "per_line" | "perLine")
    ) {
        return Ok(span_in(text, start_char, end_char).into_iter().collect());
    }

    let mut hits = Vec::new();
    let mut line_start = 0usize;
    // split_inclusive keeps the newline, so byte offsets stay aligned with `text`.
    for line in text.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let content = content.strip_suffix('\r').unwrap_or(content);
        if let Some((s, e)) = span_in(content, start_char, end_char) {
            hits.push((line_start + s, line_start + e));
        }
        line_start += line.len();
    }
    Ok(hits)
}

// --- Engine ---

/// Every step searches the original input, and claims the ranges it wants to replace or keep.
/// The output is written once, after the last step.
///
/// Rewriting the text between steps made the result depend on step order in unsafe ways: a
/// placeholder left by one step split the values that a later step was looking for.
#[wasm_bindgen]
pub struct Engine {
    session_secret: [u8; 32],
    canonical_map: HashMap<String, CanonicalEntry>,
    next_ids: HashMap<String, usize>,
    /// Ids that the input already contains as text, so they cannot be handed out.
    reserved_ids: HashSet<String>,
    /// Sorted by start, and never overlapping.
    claims: Vec<Claim>,
    exempt_spans: Vec<ExemptSpan>,
    issues: Vec<StepIssue>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.session_secret.zeroize();
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl Engine {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).expect("getrandom failed");
        Self {
            session_secret: secret,
            canonical_map: HashMap::new(),
            next_ids: HashMap::new(),
            reserved_ids: HashSet::new(),
            claims: Vec::new(),
            exempt_spans: Vec::new(),
            issues: Vec::new(),
        }
    }

    pub fn run_pipeline(&mut self, input: &str, config_json: &str) -> Result<String, JsValue> {
        let config: PipelineConfig = serde_json::from_str(config_json)
            .map_err(|e| JsValue::from_str(&format!("Invalid pipeline config: {}", e)))?;

        self.canonical_map.clear();
        self.next_ids.clear();
        self.claims.clear();
        self.exempt_spans.clear();
        self.issues.clear();
        self.reserved_ids = RE_PLACEHOLDER
            .captures_iter(input)
            .map(|caps| caps[1].to_string())
            .collect();

        for step in config.steps.iter().filter(|s| s.enabled) {
            if let Err((severity, message)) = self.execute_step(step, input) {
                self.issues.push(StepIssue {
                    step_id: step.id.clone(),
                    severity,
                    message,
                });
            }
        }
        Ok(self.render(input))
    }

    fn execute_step(&mut self, step: &StepConfig, text: &str) -> Result<(), Problem> {
        let (type_lower, default_prefix) = step_names(&step.r#type).ok_or_else(|| {
            (
                Severity::Error,
                format!(
                    "\"{}\" is not a known step type. Nothing is redacted by this step.",
                    step.r#type
                ),
            )
        })?;
        let findings = find(type_lower, text, &step.config)?;

        let mut config = step.config.clone();
        // This step masks by definition, so pin the mode rather than inheriting the
        // placeholder default from apply_redaction_mode. maskChar and maskLength still apply.
        if type_lower == "partial_mask" {
            if let Some(settings) = config.as_object_mut() {
                settings.insert("mode".to_string(), "mask".into());
                settings.remove("replacement");
            }
        }
        let spec = PassSpec {
            type_upper: &token_prefix(step.label.as_deref(), default_prefix),
            type_lower,
            config: &config,
        };
        self.claim(text, findings, &spec);
        Ok(())
    }

    /// Records a step's findings, limited to text that no earlier step has claimed.
    ///
    /// A match that is partly claimed is not dropped: whatever is left of it is still part of a
    /// value the user wants removed, so each remaining piece is redacted on its own.
    fn claim(&mut self, text: &str, findings: Findings, spec: &PassSpec) {
        let mut claims: Vec<Claim> = Vec::new();

        for (start, end) in Self::disjoint(findings.exempt) {
            claims.extend(
                self.unclaimed(start, end)
                    .into_iter()
                    .map(|(start, end)| Claim {
                        start,
                        end,
                        outcome: Outcome::Exempt,
                        rule: spec.type_upper.to_string(),
                    }),
            );
        }

        for (hit_start, hit_end) in Self::disjoint(findings.hits) {
            for (start, end) in self.unclaimed(hit_start, hit_end) {
                let original = &text[start..end];
                let is_whole = (start, end) == (hit_start, hit_end);
                if !is_whole && original.trim().is_empty() {
                    continue; // only the gap between two redacted pieces
                }
                let (fingerprint, id) = self.register_hit(text, start, end, spec);
                let replacement =
                    Self::apply_redaction_mode(original, &id, spec.config, end == hit_end);
                claims.push(Claim {
                    start,
                    end,
                    outcome: Outcome::Redacted {
                        replacement,
                        fingerprint,
                    },
                    rule: spec.type_upper.to_string(),
                });
            }
        }

        self.claims.extend(claims);
        self.claims.sort_by_key(|c| c.start);
    }

    /// Sorts ranges and trims overlaps, which arise when a detector combines several patterns or
    /// one JSON value contains another. Empty ranges are dropped.
    fn disjoint(mut spans: Vec<Span>) -> Vec<Span> {
        spans.sort_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));
        let mut cursor = 0;
        spans
            .into_iter()
            .filter_map(|(start, end)| {
                let start = start.max(cursor);
                if start >= end {
                    return None;
                }
                cursor = end;
                Some((start, end))
            })
            .collect()
    }

    /// The parts of `start..end` that no earlier step has claimed.
    fn unclaimed(&self, start: usize, end: usize) -> Vec<Span> {
        // The list is sorted and non-overlapping, so the first claim that could overlap is the
        // first whose end is past `start`.
        let from = self.claims.partition_point(|c| c.end <= start);
        let mut free = Vec::new();
        let mut cursor = start;
        for claim in self.claims[from..].iter().take_while(|c| c.start < end) {
            if claim.start > cursor {
                free.push((cursor, claim.start));
            }
            cursor = claim.end;
        }
        if cursor < end {
            free.push((cursor, end));
        }
        free
    }

    // Records a hit in the canonical map (collapsing repeat values onto one token) and returns
    // its key in the map and the placeholder id to substitute.
    fn register_hit(
        &mut self,
        text: &str,
        start: usize,
        end: usize,
        spec: &PassSpec,
    ) -> (String, String) {
        let original = &text[start..end];
        let fingerprint = self.generate_fingerprint(original);
        // Clamp context to char boundaries to avoid UTF-8 panics.
        let ctx_start = floor_char_boundary(text, start.saturating_sub(CONTEXT_WINDOW));
        let ctx_end = ceil_char_boundary(text, end + CONTEXT_WINDOW);
        let context_before = text[ctx_start..start].to_string();
        let context_after = text[end..ctx_end].to_string();
        let context = format!("{}{}", context_before, context_after);

        let next_ids = &mut self.next_ids;
        let reserved_ids = &self.reserved_ids;
        let entry = self
            .canonical_map
            .entry(fingerprint.clone())
            .or_insert_with(|| {
                let count = next_ids.entry(spec.type_upper.to_string()).or_insert(1);
                let id = loop {
                    let id = format!("{}_{}", spec.type_upper, count);
                    *count += 1;
                    if !reserved_ids.contains(&id) {
                        break id;
                    }
                };
                CanonicalEntry {
                    id,
                    r#type: spec.type_lower.to_string(),
                    original: original.to_string(),
                    fingerprint: fingerprint.clone(),
                    occurrences: 0,
                    contexts: vec![],
                    context_before,
                    context_after,
                    method: spec.type_lower.to_string(),
                    replacements: vec![],
                    output_lines: vec![],
                }
            });

        entry.occurrences += 1;
        if entry.contexts.len() < MAX_CONTEXTS && !entry.contexts.contains(&context) {
            entry.contexts.push(context);
        }
        (fingerprint, entry.id.clone())
    }

    /// Writes the output in a single forward pass, noting where each claim ends up.
    fn render(&mut self, text: &str) -> String {
        let mut output = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut line = 1usize;
        let newlines = |s: &str| s.bytes().filter(|b| *b == b'\n').count();

        for claim in &self.claims {
            let kept = &text[cursor..claim.start];
            output.push_str(kept);
            line += newlines(kept);
            cursor = claim.end;

            match &claim.outcome {
                Outcome::Redacted {
                    replacement,
                    fingerprint,
                } => {
                    if let Some(entry) = self.canonical_map.get_mut(fingerprint) {
                        if !entry.replacements.contains(replacement) {
                            entry.replacements.push(replacement.clone());
                        }
                        if entry.output_lines.len() < MAX_OUTPUT_LINES
                            && entry.output_lines.last() != Some(&line)
                        {
                            entry.output_lines.push(line);
                        }
                    }
                    output.push_str(replacement);
                    line += newlines(replacement);
                }
                Outcome::Exempt => {
                    let start = output.len();
                    let kept = &text[claim.start..claim.end];
                    output.push_str(kept);
                    line += newlines(kept);
                    self.exempt_spans.push(ExemptSpan {
                        start,
                        end: output.len(),
                        kind: "exempt",
                        rule: claim.rule.clone(),
                    });
                }
            }
        }
        output.push_str(&text[cursor..]);
        output
    }

    /// `maskLength` > 0 pins the mask to a fixed number of characters. Absent or 0 keeps the
    /// original value's length (the historical behaviour).
    fn fixed_mask_width(config: &serde_json::Value) -> Option<usize> {
        config
            .get("maskLength")
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0)
            .map(|n| n as usize)
    }

    /// `is_tail` is false for a piece of a value whose end was claimed by another step. The last
    /// characters of such a piece are from the middle of the value, so none are preserved.
    fn apply_redaction_mode(
        original: &str,
        canonical_id: &str,
        config: &serde_json::Value,
        is_tail: bool,
    ) -> String {
        if let Some(replacement) = text_setting(config, "replacement") {
            return replacement.to_string();
        }
        let mask_char = text_setting(config, "maskChar").unwrap_or("*");
        let width = Self::fixed_mask_width(config);
        match text_setting(config, "mode").unwrap_or("placeholder") {
            "preserveLastN" if is_tail => {
                let n = config
                    .get("preserveCount")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(4) as usize;
                mask_preserving_last_n(original, n, mask_char, width)
            }
            "mask" | "preserveLastN" => mask_all(original, mask_char, width),
            _ => format!("<{}>", canonical_id),
        }
    }

    fn generate_fingerprint(&self, value: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.session_secret).unwrap();
        mac.update(value.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Spans of the final output that were deliberately kept, as
    /// `[{ start, end, kind, rule }]` in byte offsets.
    pub fn get_exempt_spans_json(&self) -> String {
        serde_json::to_string(&self.exempt_spans).unwrap_or_else(|_| "[]".to_string())
    }

    /// Enabled steps that did not run in the last pipeline, as
    /// `[{ step_id, severity, message }]`.
    pub fn get_issues_json(&self) -> String {
        serde_json::to_string(&self.issues).unwrap_or_else(|_| "[]".to_string())
    }

    pub fn get_canonical_map_json(&self) -> String {
        let redaction_count: usize = self.canonical_map.values().map(|e| e.occurrences).sum();
        let wrapper = serde_json::json!({
            "meta": {
                "engine_version": env!("CARGO_PKG_VERSION"),
                "redaction_count": redaction_count
            },
            "canonical": self.canonical_map
        });
        serde_json::to_string(&wrapper)
            .unwrap_or_else(|_| r#"{"meta":{},"canonical":{}}"#.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::detect::luhn_check;
    use super::*;

    fn step(step_type: &str, config: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "id": "s1", "type": step_type, "enabled": true, "label": null, "config": config
        })
    }

    fn pipeline(steps: Vec<serde_json::Value>) -> String {
        serde_json::json!({ "version": 1, "steps": steps }).to_string()
    }

    fn run(input: &str, steps: Vec<serde_json::Value>) -> String {
        Engine::new().run_pipeline(input, &pipeline(steps)).unwrap()
    }

    /// A vendor-shaped API key with a meaningless body.
    ///
    /// The prefix and body are joined at runtime on purpose. A complete `sk_live_<body>`
    /// string sitting in the source trips GitHub's push protection, which has no way to tell a
    /// fabricated test fixture from a real leaked key — and silencing that warning per-string
    /// is the wrong habit for a repository whose whole subject is leaked secrets.
    fn sample_key(prefix: &str) -> String {
        format!("{}{}", prefix, "0123456789abcdefghijABCD")
    }

    fn run_with_map(input: &str, steps: Vec<serde_json::Value>) -> (String, serde_json::Value) {
        let mut engine = Engine::new();
        let out = engine.run_pipeline(input, &pipeline(steps)).unwrap();
        let map = serde_json::from_str(&engine.get_canonical_map_json()).unwrap();
        (out, map)
    }

    // --- Mask helpers (regression: these used byte offsets and panicked on non-ASCII) ---

    #[test]
    fn mask_all_counts_characters_not_bytes() {
        assert_eq!(mask_all("café", "*", None), "****");
        assert_eq!(mask_all("abc", "*", None), "***");
        assert_eq!(mask_all("", "*", None), "");
    }

    #[test]
    fn preserve_last_n_does_not_split_multibyte_chars() {
        // Previously panicked: byte index 4 falls inside 'é' (bytes 3..5).
        assert_eq!(mask_preserving_last_n("café", 1, "*", None), "***é");
        assert_eq!(
            mask_preserving_last_n("naïve-café", 3, "*", None),
            "*******afé"
        );
    }

    #[test]
    fn preserve_last_n_masks_values_no_longer_than_n() {
        assert_eq!(mask_preserving_last_n("ab", 4, "*", None), "**");
        assert_eq!(mask_preserving_last_n("abcd", 4, "*", None), "****");
    }

    #[test]
    fn non_ascii_input_survives_every_redaction_mode() {
        for mode in ["placeholder", "mask", "preserveLastN"] {
            let out = run(
                "héllo wörld naïve-café ☃ end",
                vec![step(
                    "replace",
                    serde_json::json!({
                        "search": "naïve-café", "mode": mode, "preserveCount": 1
                    }),
                )],
            );
            assert!(
                !out.contains("naïve-café"),
                "mode {} left the value: {}",
                mode,
                out
            );
        }
    }

    // --- Luhn / credit card ---

    #[test]
    fn luhn_accepts_known_test_cards_and_rejects_corruption() {
        assert!(luhn_check("4111111111111111")); // Visa, 16
        assert!(luhn_check("378282246310005")); // Amex, 15
        assert!(luhn_check("4222222222222")); // Visa, 13
        assert!(!luhn_check("4111111111111112")); // bad check digit
        assert!(!luhn_check("411111111111")); // 12 digits, too short
    }

    #[test]
    fn credit_card_detects_13_15_and_16_digit_cards() {
        // Regression: the pattern only matched 16 digits, so Amex and 13-digit Visa
        // were never redacted even though luhn_check accepted 13-19.
        for card in ["4111111111111111", "378282246310005", "4222222222222"] {
            let out = run(
                &format!("card {} end", card),
                vec![step("credit_card", serde_json::json!({}))],
            );
            assert!(
                !out.contains(card),
                "card {} was not redacted: {}",
                card,
                out
            );
        }
    }

    #[test]
    fn credit_card_ignores_luhn_invalid_digit_runs() {
        let out = run(
            "ref 1234567812345678 end",
            vec![step("credit_card", serde_json::json!({}))],
        );
        assert!(
            out.contains("1234567812345678"),
            "luhn-invalid number should survive: {}",
            out
        );
    }

    #[test]
    fn credit_card_handles_grouped_digits() {
        let out = run(
            "4111 1111 1111 1111",
            vec![step("credit_card", serde_json::json!({}))],
        );
        assert_eq!(out, "<CC_1>");
    }

    // --- Username step honours redaction config (previously hardcoded a placeholder) ---

    #[test]
    fn username_step_respects_mask_mode() {
        let out = run(
            "hello @alicesmith bye",
            vec![step(
                "username",
                serde_json::json!({ "mode": "mask", "maskChar": "#" }),
            )],
        );
        assert_eq!(out, "hello @########## bye");
    }

    #[test]
    fn username_step_keeps_the_marker_and_redacts_only_the_name() {
        let out = run(
            "path /home/alice end",
            vec![step("username", serde_json::json!({}))],
        );
        assert_eq!(out, "path /home/<USERNAME_1> end");
    }

    // --- API keys ---

    #[test]
    fn api_key_matches_real_world_prefixed_formats() {
        // One per real-world shape: single segment, and one to three labelled segments
        // before the random blob.
        for prefix in [
            "sk_",
            "sk_live_",
            "pk_test_",
            "sk-proj-",
            "sk-ant-api03-",
            "secret_production_",
        ] {
            let key = sample_key(prefix);
            let out = run(
                &format!("config {} end", key),
                vec![step("apikey", serde_json::json!({}))],
            );
            assert!(!out.contains(&key), "{} was not redacted: {}", key, out);
        }
    }

    #[test]
    fn api_key_ignores_ordinary_snake_case_identifiers() {
        // The final segment must be 20+ characters, so prose-shaped identifiers survive.
        for identifier in [
            "secret_manager_configuration_value",
            "api_response_configuration_identifier",
            "key_name_for_the_thing_here",
            "token_expiry_in_seconds",
        ] {
            let out = run(
                &format!("field {} end", identifier),
                vec![step("apikey", serde_json::json!({}))],
            );
            assert!(
                out.contains(identifier),
                "{} was wrongly redacted: {}",
                identifier,
                out
            );
        }
    }

    #[test]
    fn api_key_prefix_option_handles_segmented_keys() {
        let out = run(
            &format!("k {} end", sample_key("sk_live_")),
            vec![step("apikey", serde_json::json!({ "prefix": "sk_live_" }))],
        );
        assert_eq!(out, "k <APIKEY_1> end");
    }

    #[test]
    fn api_key_prefix_option_still_scopes_the_match() {
        // A different prefix must not be caught when one is specified explicitly.
        let other = sample_key("pk_test_");
        let out = run(
            &other,
            vec![step("apikey", serde_json::json!({ "prefix": "sk_live_" }))],
        );
        assert_eq!(out, other);
    }

    // --- SSN (regression: the pattern used unsupported lookahead and panicked on first use) ---

    #[test]
    fn ssn_step_redacts_valid_numbers_in_each_separator_style() {
        for ssn in ["123-45-6789", "123 45 6789", "123456789"] {
            let out = run(
                &format!("ssn {} end", ssn),
                vec![step("ssn", serde_json::json!({}))],
            );
            assert!(!out.contains(ssn), "{} was not redacted: {}", ssn, out);
        }
    }

    #[test]
    fn ssn_step_skips_ranges_that_are_never_issued() {
        for invalid in [
            "000-45-6789",
            "666-45-6789",
            "900-45-6789",
            "987-65-4321",
            "123-00-6789",
            "123-45-0000",
        ] {
            let out = run(
                &format!("v {} end", invalid),
                vec![step("ssn", serde_json::json!({}))],
            );
            assert!(
                out.contains(invalid),
                "{} should not be treated as an SSN: {}",
                invalid,
                out
            );
        }
    }

    #[test]
    fn every_builtin_detector_pattern_compiles() {
        // Guards against another unsupported-syntax regex slipping in behind a LazyLock.
        let probe = "a@b.co 10.0.0.1 00:11:22:33:44:55 host.example.com \
                     eyJhbGciOiJ9.eyJzdWIifQ.sig 123e4567-e89b-12d3-a456-426614174000 \
                     555-123-4567 123-45-6789 4111111111111111 sk_abcdefghij1234567890 \
                     https://x.test/p?q=1 @alice ya29.aaaa /home/bob";
        for step_type in [
            "email",
            "ipv4",
            "ipv6",
            "mac",
            "hostname",
            "jwt",
            "uuid",
            "phone",
            "ssn",
            "credit_card",
            "apikey",
            "url",
            "username",
            "base64",
            "oauth",
        ] {
            let out = run(probe, vec![step(step_type, serde_json::json!({}))]);
            assert!(!out.is_empty(), "{} produced no output", step_type);
        }
    }

    // --- Canonical map behaviour ---

    #[test]
    fn repeated_values_share_one_token_and_count_occurrences() {
        let (out, map) = run_with_map(
            "a@x.com then b@x.com then a@x.com",
            vec![step("email", serde_json::json!({}))],
        );
        assert_eq!(out, "<EMAIL_1> then <EMAIL_2> then <EMAIL_1>");
        assert_eq!(map["meta"]["redaction_count"], 3);
        let entries: Vec<_> = map["canonical"].as_object().unwrap().values().collect();
        assert_eq!(entries.len(), 2, "two distinct values expected");
    }

    #[test]
    fn fingerprints_differ_between_sessions_for_the_same_value() {
        let (_, a) = run_with_map("a@x.com", vec![step("email", serde_json::json!({}))]);
        let (_, b) = run_with_map("a@x.com", vec![step("email", serde_json::json!({}))]);
        let key_a = a["canonical"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        let key_b = b["canonical"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        assert_ne!(
            key_a, key_b,
            "per-session HMAC secret should change the fingerprint"
        );
    }

    #[test]
    fn context_is_captured_without_panicking_on_multibyte_neighbours() {
        let (_, map) = run_with_map(
            "☃☃☃☃☃☃☃☃☃☃ a@x.com ☃☃☃☃☃☃☃☃☃☃",
            vec![step("email", serde_json::json!({}))],
        );
        let entry = map["canonical"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert!(entry["context_before"].as_str().unwrap().contains('☃'));
        assert!(entry["context_after"].as_str().unwrap().contains('☃'));
    }

    // --- Filters ---

    #[test]
    fn email_allowed_domains_are_skipped_including_subdomains() {
        let out = run(
            "keep me@corp.com and me@eu.corp.com but not me@other.com",
            vec![step(
                "email",
                serde_json::json!({ "allowedDomains": ["corp.com"] }),
            )],
        );
        assert!(out.contains("me@corp.com"));
        assert!(out.contains("me@eu.corp.com"));
        assert!(!out.contains("me@other.com"));
    }

    #[test]
    fn ipv4_excluded_subnets_are_skipped() {
        let out = run(
            "10.1.2.3 and 8.8.8.8",
            vec![step(
                "ipv4",
                serde_json::json!({ "excludeSubnets": ["10.0.0.0/8"] }),
            )],
        );
        assert!(out.contains("10.1.2.3"));
        assert!(!out.contains("8.8.8.8"));
    }

    #[test]
    fn subnet_matching_handles_edges() {
        assert!(is_in_subnet("10.0.0.1", "10.0.0.0/8"));
        assert!(!is_in_subnet("11.0.0.1", "10.0.0.0/8"));
        assert!(is_in_subnet("1.2.3.4", "0.0.0.0/0"));
        assert!(is_in_subnet("1.2.3.4", "1.2.3.4/32"));
        assert!(!is_in_subnet("not-an-ip", "10.0.0.0/8"));
        assert!(!is_in_subnet("10.0.0.1", "10.0.0.0/33"));
    }

    // --- Structural detectors ---

    #[test]
    fn json_key_redacts_only_the_configured_keys() {
        let out = run(
            r#"{"password":"hunter2","user":"alice"}"#,
            vec![step("jsonKey", serde_json::json!({ "keys": ["password"] }))],
        );
        assert!(!out.contains("hunter2"));
        assert!(out.contains("alice"));
    }

    #[test]
    fn query_param_and_header_steps_redact_values() {
        let out = run(
            "GET /a?token=abc123&x=1",
            vec![step(
                "queryParam",
                serde_json::json!({ "names": ["token"] }),
            )],
        );
        assert!(!out.contains("abc123"), "{}", out);
        assert!(out.contains("x=1"));

        let out = run(
            "Authorization: Bearer xyz\r\nAccept: */*",
            vec![step(
                "header",
                serde_json::json!({ "names": ["Authorization"] }),
            )],
        );
        assert!(!out.contains("Bearer xyz"), "{}", out);
        assert!(out.contains("Accept: */*"));
    }

    #[test]
    fn named_target_steps_are_noops_when_no_names_configured() {
        let input = r#"{"password":"hunter2"}"#;
        for (t, field) in [
            ("jsonKey", "keys"),
            ("queryParam", "names"),
            ("header", "names"),
        ] {
            assert_eq!(run(input, vec![step(t, serde_json::json!({}))]), input);
            assert_eq!(
                run(input, vec![step(t, serde_json::json!({ field: [] }))]),
                input
            );
        }
    }

    // --- Config robustness ---

    #[test]
    fn empty_and_unknown_steps_pass_text_through() {
        assert_eq!(
            run(
                "text",
                vec![step("regex", serde_json::json!({ "pattern": "" }))]
            ),
            "text"
        );
        assert_eq!(
            run("text", vec![step("not_a_real_step", serde_json::json!({}))]),
            "text"
        );
        assert_eq!(run("text", vec![]), "text");
    }

    // Note: the Err path of run_pipeline builds a JsValue, which aborts off-wasm.
    // Covering it needs wasm-bindgen-test under a headless browser.

    #[test]
    fn disabled_steps_are_skipped() {
        let cfg = serde_json::json!({ "version": 1, "steps": [
            { "id": "a", "type": "email", "enabled": false, "label": null, "config": {} }
        ]})
        .to_string();
        assert_eq!(
            Engine::new().run_pipeline("a@x.com", &cfg).unwrap(),
            "a@x.com"
        );
    }

    #[test]
    fn custom_label_drives_the_token_prefix_and_is_sanitised() {
        let cfg = serde_json::json!({ "version": 1, "steps": [
            { "id": "a", "type": "email", "enabled": true, "label": "My Step!", "config": {} }
        ]})
        .to_string();
        assert_eq!(
            Engine::new().run_pipeline("a@x.com", &cfg).unwrap(),
            "<MY_STEP__1>"
        );
    }

    #[test]
    fn replacement_override_beats_the_mode() {
        let out = run(
            "a@x.com",
            vec![step(
                "email",
                serde_json::json!({
                    "mode": "mask", "replacement": "[GONE]"
                }),
            )],
        );
        assert_eq!(out, "[GONE]");
    }

    #[test]
    fn empty_mask_char_falls_back_to_asterisk() {
        let out = run(
            "a@x.com",
            vec![step(
                "email",
                serde_json::json!({
                    "mode": "mask", "maskChar": ""
                }),
            )],
        );
        assert_eq!(out, "*".repeat("a@x.com".len()));
    }

    // --- jsonKey: value scanning (was a plain-string-only regex) ---

    #[test]
    fn json_key_redacts_non_string_values() {
        let out = run(
            r#"{"port":8080,"active":true,"note":null,"ratio":-1.5e3,"keep":"me"}"#,
            vec![step(
                "jsonKey",
                serde_json::json!({ "keys": ["port", "active", "note", "ratio"] }),
            )],
        );
        assert_eq!(
            out,
            r#"{"port":<JSON_1>,"active":<JSON_2>,"note":<JSON_3>,"ratio":<JSON_4>,"keep":"me"}"#
        );
    }

    #[test]
    fn json_key_handles_escaped_quotes_in_string_values() {
        // The old pattern `"([^"]+)"` stopped at the backslash-escaped quote and produced
        // `"<JSON_1>"nter2"`, leaking the tail of the secret.
        let out = run(
            r#"{"password":"hu\"nter2"}"#,
            vec![step("jsonKey", serde_json::json!({ "keys": ["password"] }))],
        );
        assert_eq!(out, r#"{"password":"<JSON_1>"}"#);
        assert!(!out.contains("nter2"));
    }

    #[test]
    fn json_key_redacts_whole_nested_structures() {
        let out = run(
            r#"{"data":{"a":[1,{"b":"x"}]},"keep":1}"#,
            vec![step("jsonKey", serde_json::json!({ "keys": ["data"] }))],
        );
        assert_eq!(out, r#"{"data":<JSON_1>,"keep":1}"#);
    }

    #[test]
    fn json_key_keeps_quotes_so_string_values_stay_parseable() {
        let out = run(
            r#"{"password":"hunter2","user":"alice"}"#,
            vec![step("jsonKey", serde_json::json!({ "keys": ["password"] }))],
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_ok(),
            "{}",
            out
        );
    }

    #[test]
    fn json_key_tolerates_malformed_json() {
        for input in [
            r#"{"password":"unterminated"#,
            r#"{"data":{"unbalanced":1"#,
            r#"{"password":}"#,
            r#"log line "password": trailing"#,
        ] {
            // Must not panic and must not mangle text it cannot parse a value out of.
            let out = run(
                input,
                vec![step(
                    "jsonKey",
                    serde_json::json!({ "keys": ["password", "data"] }),
                )],
            );
            assert!(!out.is_empty(), "empty output for {}", input);
        }
    }

    #[test]
    fn json_key_matches_keys_case_insensitively_with_spacing() {
        let out = run(
            r#"{"PassWord"  :   "hunter2"}"#,
            vec![step("jsonKey", serde_json::json!({ "keys": ["password"] }))],
        );
        assert!(!out.contains("hunter2"), "{}", out);
    }

    // --- Fixed-width masking (mask output no longer discloses value length) ---

    #[test]
    fn mask_length_pins_the_output_width() {
        let short = run(
            "a@b.co",
            vec![step(
                "email",
                serde_json::json!({ "mode": "mask", "maskLength": 8 }),
            )],
        );
        let long = run(
            "a.very.long.address@example.com",
            vec![step(
                "email",
                serde_json::json!({ "mode": "mask", "maskLength": 8 }),
            )],
        );
        assert_eq!(short, "********");
        assert_eq!(long, "********");
    }

    #[test]
    fn mask_length_absent_preserves_value_length() {
        let out = run(
            "a@b.co",
            vec![step("email", serde_json::json!({ "mode": "mask" }))],
        );
        assert_eq!(out, "******");
    }

    #[test]
    fn mask_length_applies_to_preserve_last_n() {
        let out = run(
            "4111111111111111",
            vec![step(
                "credit_card",
                serde_json::json!({ "mode": "preserveLastN", "preserveCount": 4, "maskLength": 6 }),
            )],
        );
        assert_eq!(out, "******1111");
    }

    #[test]
    fn mask_length_still_masks_values_shorter_than_preserve_count() {
        let out = mask_preserving_last_n("ab", 4, "*", Some(6));
        assert_eq!(out, "******");
    }

    #[test]
    fn mask_length_zero_is_treated_as_unset() {
        let out = run(
            "a@b.co",
            vec![step(
                "email",
                serde_json::json!({ "mode": "mask", "maskLength": 0 }),
            )],
        );
        assert_eq!(out, "******");
    }

    // --- partialMask scope ---

    #[test]
    fn partial_mask_line_scope_applies_to_every_line() {
        let out = run(
            "2026-01-01 alpha\n2026-01-02 beta\n2026-01-03 gamma",
            vec![step(
                "partialMask",
                serde_json::json!({ "start": 0, "end": 10, "scope": "line", "maskChar": "#" }),
            )],
        );
        assert_eq!(out, "########## alpha\n########## beta\n########## gamma");
    }

    #[test]
    fn partial_mask_document_scope_remains_a_single_span() {
        let out = run(
            "2026-01-01 alpha\n2026-01-02 beta",
            vec![step(
                "partialMask",
                serde_json::json!({ "start": 0, "end": 10, "maskChar": "#" }),
            )],
        );
        assert_eq!(out, "########## alpha\n2026-01-02 beta");
    }

    #[test]
    fn partial_mask_line_scope_clamps_to_short_lines() {
        let out = run(
            "abcdefgh\nab\n\nabcdefgh",
            vec![step(
                "partialMask",
                serde_json::json!({ "start": 2, "end": 6, "scope": "line", "maskChar": "*" }),
            )],
        );
        // Short lines are masked only as far as they go; the empty line is untouched.
        assert_eq!(out, "ab****gh\nab\n\nab****gh");
    }

    #[test]
    fn partial_mask_line_scope_preserves_crlf() {
        let out = run(
            "abcdef\r\nabcdef",
            vec![step(
                "partialMask",
                serde_json::json!({ "start": 0, "end": 3, "scope": "line", "maskChar": "#" }),
            )],
        );
        assert_eq!(out, "###def\r\n###def");
    }

    #[test]
    fn partial_mask_line_scope_handles_multibyte_columns() {
        let out = run(
            "héllo wörld\ncafés anyone",
            vec![step(
                "partialMask",
                serde_json::json!({ "start": 0, "end": 5, "scope": "line", "maskChar": "#" }),
            )],
        );
        assert_eq!(out, "##### wörld\n##### anyone");
    }

    // --- Cross-step interaction ---

    #[test]
    fn allowlisted_email_survives_later_steps() {
        // An allowlisted value is protected for the rest of the run, including the local part
        // a username step would mask and the domain a hostname step would match.
        let out = run(
            "reporter ops@corp.com end",
            vec![
                step(
                    "email",
                    serde_json::json!({ "allowedDomains": ["corp.com"] }),
                ),
                serde_json::json!({
                    "id": "s2", "type": "username", "enabled": true, "label": null, "config": {}
                }),
                serde_json::json!({
                    "id": "s3", "type": "hostname", "enabled": true, "label": null, "config": {}
                }),
            ],
        );
        assert_eq!(out, "reporter ops@corp.com end");
    }

    #[test]
    fn exemption_is_scoped_to_the_matched_span_not_the_value() {
        // Allowlisting the domain keeps the address intact, but an unrelated hostname using
        // the same domain is still redacted.
        let out = run(
            "mail ops@corp.com host api.corp.com",
            vec![
                step(
                    "email",
                    serde_json::json!({ "allowedDomains": ["corp.com"] }),
                ),
                serde_json::json!({
                    "id": "s2", "type": "hostname", "enabled": true, "label": null, "config": {}
                }),
            ],
        );
        assert_eq!(out, "mail ops@corp.com host <HOSTNAME_1>");
    }

    #[test]
    fn excluded_subnet_survives_later_steps() {
        let out = run(
            "internal 10.4.1.9 and 8.8.8.8",
            vec![
                step(
                    "ipv4",
                    serde_json::json!({ "excludeSubnets": ["10.0.0.0/8"] }),
                ),
                serde_json::json!({
                    "id": "s2", "type": "regex", "enabled": true, "label": "Digits",
                    "config": { "pattern": r"\d+\.\d+\.\d+\.\d+" }
                }),
            ],
        );
        assert_eq!(out, "internal 10.4.1.9 and <IPV4_1>");
    }

    #[test]
    fn emitted_placeholders_are_not_matched_again() {
        // The token a step wrote is protected, so a later rule cannot chew into it.
        let out = run(
            "a@x.com",
            vec![
                step("email", serde_json::json!({})),
                serde_json::json!({
                    "id": "s2", "type": "regex", "enabled": true, "label": "Second",
                    "config": { "pattern": "EMAIL_1" }
                }),
            ],
        );
        assert_eq!(out, "<EMAIL_1>");
    }

    #[test]
    fn a_validity_rejection_does_not_protect_the_text() {
        // A non-Luhn digit run was never a card, so a later rule may still redact it.
        let out = run(
            "ref 1234567812345678 end",
            vec![
                step("credit_card", serde_json::json!({})),
                serde_json::json!({
                    "id": "s2", "type": "regex", "enabled": true, "label": "Digits",
                    "config": { "pattern": r"\d{16}" }
                }),
            ],
        );
        assert_eq!(out, "ref <DIGITS_1> end");
    }

    #[test]
    fn protection_survives_length_changing_rewrites() {
        // The exempt span sits after a replacement that shortens the text, so its offsets must
        // be translated, not just carried.
        let out = run(
            "token sk_abcdefghij1234567890 keep ops@corp.com tail",
            vec![
                step("apikey", serde_json::json!({})),
                step(
                    "email",
                    serde_json::json!({ "allowedDomains": ["corp.com"] }),
                ),
                serde_json::json!({
                    "id": "s3", "type": "hostname", "enabled": true, "label": null, "config": {}
                }),
            ],
        );
        assert_eq!(out, "token <APIKEY_1> keep ops@corp.com tail");
    }

    #[test]
    fn exempt_spans_are_reported_in_final_output_coordinates() {
        let mut engine = Engine::new();
        let cfg = pipeline(vec![
            step("apikey", serde_json::json!({})),
            step(
                "email",
                serde_json::json!({ "allowedDomains": ["corp.com"] }),
            ),
        ]);
        let out = engine
            .run_pipeline("k sk_abcdefghij1234567890 m ops@corp.com", &cfg)
            .unwrap();
        let spans: serde_json::Value =
            serde_json::from_str(&engine.get_exempt_spans_json()).unwrap();
        let span = &spans[0];
        let (start, end) = (
            span["start"].as_u64().unwrap() as usize,
            span["end"].as_u64().unwrap() as usize,
        );
        assert_eq!(&out[start..end], "ops@corp.com");
        assert_eq!(span["kind"], "exempt");
        assert_eq!(span["rule"], "EMAIL");
    }

    #[test]
    fn protection_holds_at_the_very_start_and_end_of_the_text() {
        let out = run(
            "ops@corp.com",
            vec![
                step(
                    "email",
                    serde_json::json!({ "allowedDomains": ["corp.com"] }),
                ),
                serde_json::json!({
                    "id": "s2", "type": "hostname", "enabled": true, "label": null, "config": {}
                }),
            ],
        );
        assert_eq!(out, "ops@corp.com");
    }

    #[test]
    fn adjacent_protected_spans_do_not_block_the_text_between_them() {
        // Two tokens written back to back must not merge into a span that swallows the
        // separator, or a later step could never match anything in between.
        let out = run(
            "a@x.com b@y.com middle c@z.com",
            vec![
                step("email", serde_json::json!({})),
                serde_json::json!({
                    "id": "s2", "type": "regex", "enabled": true, "label": "Mid",
                    "config": { "pattern": "middle" }
                }),
            ],
        );
        assert_eq!(out, "<EMAIL_1> <EMAIL_2> <MID_1> <EMAIL_3>");
    }

    #[test]
    fn repeated_exemption_of_the_same_span_is_idempotent() {
        // Two email steps with the same allowlist exempt the same range twice; the merged
        // span list must stay well formed.
        let out = run(
            "ops@corp.com and api.corp.com",
            vec![
                step(
                    "email",
                    serde_json::json!({ "allowedDomains": ["corp.com"] }),
                ),
                serde_json::json!({
                    "id": "s2", "type": "email", "enabled": true, "label": null,
                    "config": { "allowedDomains": ["corp.com"] }
                }),
                serde_json::json!({
                    "id": "s3", "type": "hostname", "enabled": true, "label": null, "config": {}
                }),
            ],
        );
        assert_eq!(out, "ops@corp.com and <HOSTNAME_1>");
    }

    #[test]
    fn many_protected_spans_stay_fast_across_steps() {
        // unclaimed() binary-searches the sorted claim list; a linear scan here would make
        // the second step quadratic in the number of redactions from the first.
        let input = (0..5_000)
            .map(|i| format!("user{}@example.com ", i))
            .collect::<String>();
        let out = run(
            &input,
            vec![
                step("email", serde_json::json!({})),
                serde_json::json!({
                    "id": "s2", "type": "regex", "enabled": true, "label": "Tok",
                    "config": { "pattern": "EMAIL_[0-9]+" }
                }),
            ],
        );
        assert!(
            out.contains("<EMAIL_5000>"),
            "tokens must survive the second step"
        );
        assert!(
            !out.contains("<TOK_"),
            "protected tokens must not be re-matched"
        );
    }

    // --- Multi-step pipelines ---

    #[test]
    fn steps_run_in_order_and_each_gets_its_own_token_space() {
        let out = run(
            "mail a@x.com ip 8.8.8.8",
            vec![
                step("email", serde_json::json!({})),
                serde_json::json!({ "id": "s2", "type": "ipv4", "enabled": true, "label": null, "config": {} }),
            ],
        );
        assert_eq!(out, "mail <EMAIL_1> ip <IPV4_1>");
    }

    #[test]
    fn partial_mask_uses_character_offsets() {
        let out = run(
            "héllo world",
            vec![step(
                "partialMask",
                serde_json::json!({
                    "start": 0, "end": 5, "maskChar": "#"
                }),
            )],
        );
        assert_eq!(out, "##### world");
    }

    #[test]
    fn partial_mask_is_a_noop_for_degenerate_ranges() {
        for (s, e) in [(0, 0), (5, 2), (99, 120)] {
            assert_eq!(
                run(
                    "short",
                    vec![step(
                        "partialMask",
                        serde_json::json!({ "start": s, "end": e })
                    )]
                ),
                "short",
                "range {}..{} should be a no-op",
                s,
                e
            );
        }
    }

    #[test]
    fn large_input_with_many_matches_completes_quickly() {
        // Guards the single-pass rewrite against the previous O(n*m) replace_range loop.
        let input = (0..5_000)
            .map(|i| format!("user{}@example.com ", i))
            .collect::<String>();
        let out = run(&input, vec![step("email", serde_json::json!({}))]);
        assert!(!out.contains("@example.com"));
        assert!(out.contains("<EMAIL_5000>"));
    }

    // --- Overlapping steps ---

    fn steps(list: &[(&str, serde_json::Value)]) -> Vec<serde_json::Value> {
        list.iter()
            .enumerate()
            .map(|(i, (step_type, config))| {
                serde_json::json!({
                    "id": format!("s{i}"), "type": step_type, "enabled": true, "config": config
                })
            })
            .collect()
    }

    fn run_one(step_type: &str, input: &str) -> String {
        run(input, vec![step(step_type, serde_json::json!({}))])
    }

    #[test]
    fn a_partly_redacted_value_still_has_its_remainder_redacted() {
        let out = run(
            "Cookie: sid=SECRETSESSION; tok=eyJhbGciOi.eyJzdWIi.abc123; last=TAIL",
            steps(&[
                ("jwt", serde_json::json!({})),
                ("header", serde_json::json!({ "names": ["Cookie"] })),
            ]),
        );
        assert_eq!(out, "Cookie: <HEADER_1><JWT_1><HEADER_2>");
    }

    #[test]
    fn a_placeholder_does_not_hide_the_rest_of_a_match_from_later_steps() {
        // The uuid sits in the middle of the URL, and `<` cannot appear in a URL, so searching
        // rewritten text would stop at the placeholder and leave the query string.
        let out = run(
            "https://x.com/u/123e4567-e89b-12d3-a456-426614174000?token=SECRET end",
            steps(&[
                ("uuid", serde_json::json!({})),
                ("url", serde_json::json!({})),
            ]),
        );
        assert_eq!(out, "<URL_1><UUID_1><URL_2> end");
    }

    #[test]
    fn an_exempt_value_survives_inside_a_redacted_one() {
        let out = run(
            "https://bob:pw@10.0.0.1/secret",
            steps(&[
                (
                    "ipv4",
                    serde_json::json!({ "excludeSubnets": ["10.0.0.0/8"] }),
                ),
                ("url", serde_json::json!({})),
            ]),
        );
        assert_eq!(out, "<URL_1>10.0.0.1<URL_2>");
    }

    #[test]
    fn preserve_last_n_shows_nothing_from_the_middle_of_a_split_value() {
        let out = run(
            r#"{"note":"hunter2 bob@x.com"}"#,
            steps(&[
                ("email", serde_json::json!({})),
                (
                    "jsonKey",
                    serde_json::json!({ "keys": ["note"], "mode": "preserveLastN", "preserveCount": 3 }),
                ),
            ]),
        );
        assert_eq!(out, r#"{"note":"********<EMAIL_1>"}"#);
    }

    // --- IPv6 ---

    #[test]
    fn ipv6_redacts_every_notation_completely() {
        for address in [
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "fe80::1ff:fe23:4567:890a",
            "2001:db8::8a2e:370:7334",
            "2001:db8::",
            "::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(run_one("ipv6", address), "<IPV6_1>");
            assert_eq!(
                run_one("ipv6", &format!("from {address}, ok")),
                "from <IPV6_1>, ok"
            );
            assert_eq!(
                run_one("ipv6", &format!("host:{address}.")),
                "host:<IPV6_1>."
            );
        }
        assert_eq!(run_one("ipv6", "[::1]:8080"), "[<IPV6_1>]:8080");
        assert_eq!(run_one("ipv6", "fe80::1%eth0"), "<IPV6_1>%eth0");
        assert_eq!(run_one("ipv6", "1:2:3:4:5:6:7:8:443"), "<IPV6_1>:443");
    }

    #[test]
    fn ipv6_ignores_other_colon_separated_text() {
        for text in [
            "at 12:30:45 today",
            "00:11:22:33:44:55",
            "std::vec::Vec foo::add() Abc::zoo",
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD",
        ] {
            assert_eq!(run_one("ipv6", text), text);
        }
    }

    // --- Card numbers next to other digits ---

    #[test]
    fn credit_card_is_found_next_to_other_numbers() {
        for (input, expected) in [
            ("4111 1111 1111 1111 12/27 cvv 123", "<CC_1> 12/27 cvv 123"),
            ("4111111111111111 123", "<CC_1> 123"),
            ("378282246310005 100.00", "<CC_1> 100.00"),
            ("3782 822463 10005 12/27", "<CC_1> 12/27"),
            ("order 77 4111-1111-1111-1111", "order 77 <CC_1>"),
            ("41111111 11111111 12/27", "<CC_1> 12/27"),
            ("card_4111111111111111", "card_<CC_1>"),
        ] {
            assert_eq!(run_one("credit_card", input), expected);
        }
    }

    #[test]
    fn credit_card_leaves_tables_of_numbers_alone() {
        let row = "10 200 3000 45 678 9012 345 67 8901 23 456 7890";
        assert_eq!(run_one("credit_card", row), row);
    }

    // --- API key coverage ---

    #[test]
    fn api_key_redacts_bodies_that_contain_separators() {
        let blob = "AbCdEfGhIjKlMnOpQrStUvWx12";
        for prefix in ["sk-proj-", "sk-ant-api03-", "sk_live_"] {
            for key in [
                format!("{prefix}{blob}_{blob}-{blob}"),
                format!("{prefix}{blob}-{blob}_xyz-AA"),
                format!("{prefix}a1B2c3D4-e5F6g7H8_i9J0k1L2-m3N4o5P6"),
            ] {
                assert_eq!(
                    run_one("apikey", &format!("key {key} end")),
                    "key <APIKEY_1> end"
                );
            }
        }
    }

    #[test]
    fn api_key_recognises_vendor_formats() {
        let body = "0123456789abcdefghijABCDEFGHIJ012345";
        // Joined at runtime for the same reason as `sample_key`.
        for (prefix, body) in [
            ("AKIA", "ABCDEFGH01234567"),
            ("ghp_", body),
            ("github_pat_", body),
            ("glpat-", body),
            ("AIza", body),
            ("xoxb-", body),
            ("npm_", body),
        ] {
            assert_eq!(run_one("apikey", &format!("{prefix}{body}")), "<APIKEY_1>");
        }
    }

    #[test]
    fn api_key_recognises_values_assigned_to_a_key_name() {
        let value = "abcdefgh12345678";
        for (before, after) in [
            ("api_key=", ""),
            ("X-Api-Key: ", ""),
            (r#"{"clientSecret": ""#, r#""}"#),
            (r#"{\"access_token\":\""#, r#"\"}"#),
        ] {
            assert_eq!(
                run_one("apikey", &format!("{before}{value}{after}")),
                format!("{before}<APIKEY_1>{after}")
            );
        }
    }

    // --- Usernames and phone numbers ---

    #[test]
    fn username_covers_common_paths_and_dotted_names() {
        for (input, expected) in [
            ("/Users/bob/x", "/Users/<USERNAME_1>/x"),
            (r"C:\Users\bob\x", r"C:\Users\<USERNAME_1>\x"),
            (r"C:\\Users\\bob\\x", r"C:\\Users\\<USERNAME_1>\\x"),
            ("USER=bob", "USER=<USERNAME_1>"),
            ("/home/john.smith/x", "/home/<USERNAME_1>/x"),
            ("ask @alice.", "ask @<USERNAME_1>."),
        ] {
            assert_eq!(run_one("username", input), expected);
        }
        let long = "a".repeat(40);
        assert_eq!(
            run_one("username", &format!("/home/{long}/x")),
            "/home/<USERNAME_1>/x"
        );
    }

    #[test]
    fn phone_covers_international_and_national_formats() {
        for number in [
            "+44 20 7946 0958",
            "+44 (0)20 7946 0958",
            "+447911123456",
            "+1-555-123-4567",
            "(555) 123-4567",
            "555.123.4567",
            "1-800-555-0199",
            "020 7946 0958",
            "07911 123456",
        ] {
            assert_eq!(
                run_one("phone", &format!("call {number}, ok")),
                "call <PHONE_1>, ok",
                "{number}"
            );
        }
        // Digits after the number must not make it too long to be recognised.
        assert_eq!(
            run_one("phone", "+44 7911 123456 2026 10"),
            "<PHONE_1> 2026 10"
        );
    }

    #[test]
    fn phone_ignores_timestamps_and_long_identifiers() {
        for text in [
            "ts=1766829753123",
            "ts=1766829753",
            "id 12345678901234567890",
            "2026-12-27T10:02:33 +0000 2026",
        ] {
            assert_eq!(run_one("phone", text), text);
        }
    }

    // --- JSON in strings, and JSON that was cut off ---

    fn run_json(input: &str) -> String {
        run(
            input,
            vec![step(
                "jsonKey",
                serde_json::json!({ "keys": ["password", "data"] }),
            )],
        )
    }

    #[test]
    fn json_key_reads_json_embedded_in_a_string() {
        for (input, expected) in [
            (
                r#"{"msg":"{\"password\":\"hunter2\",\"a\":1}"}"#,
                r#"{"msg":"{\"password\":\"<JSON_1>\",\"a\":1}"}"#,
            ),
            // An escaped quote inside the embedded string.
            (
                r#"{\"password\":\"hun\\\"ter2\",\"a\":1}"#,
                r#"{\"password\":\"<JSON_1>\",\"a\":1}"#,
            ),
            (
                r#"{\"data\":{\"x\":\"}\"},\"a\":1}"#,
                r#"{\"data\":<JSON_1>,\"a\":1}"#,
            ),
            (r#"{\"password\":1234}"#, r#"{\"password\":<JSON_1>}"#),
            (
                r#"{\\\"password\\\":\\\"hunter2\\\"}"#,
                r#"{\\\"password\\\":\\\"<JSON_1>\\\"}"#,
            ),
        ] {
            assert_eq!(run_json(input), expected);
        }
    }

    #[test]
    fn json_key_redacts_values_that_are_cut_off() {
        for (input, expected) in [
            (r#"{"password":"hunter2 trunc"#, r#"{"password":"<JSON_1>"#),
            (
                "{\"password\":\"hunter2 trunc\n{\"user\":\"al\"}",
                "{\"password\":\"<JSON_1>\n{\"user\":\"al\"}",
            ),
            (
                r#"{"msg":"{\"password\":\"hunt","a":1}"#,
                r#"{"msg":"{\"password\":\"<JSON_1>","a":1}"#,
            ),
            (
                "{\"data\":{\"a\":\"SECRET\nnext line",
                "{\"data\":<JSON_1>\nnext line",
            ),
            ("{\"data\":{\n  \"a\": \"SECRET\"\n", "{\"data\":<JSON_1>"),
        ] {
            assert_eq!(run_json(input), expected);
        }
    }

    #[test]
    fn many_cut_off_values_stay_fast() {
        // Looking for the end of each one separately is quadratic in the number of lines.
        let input = "{\"data\":{\"a\":\"SECRET\n".repeat(20_000);
        let out = run_json(&input);
        assert_eq!(out, "{\"data\":<JSON_1>\n".repeat(20_000));
    }

    #[test]
    fn json_key_redacts_strings_with_raw_line_breaks() {
        assert_eq!(
            run_json("{\"password\":\"line1\nline2\",\"a\":1}"),
            "{\"password\":\"<JSON_1>\",\"a\":1}"
        );
    }

    #[test]
    fn json_key_handles_bare_values_ending_in_any_letter() {
        // `à` and `Å` end in the bytes 0xA0 and 0x85, which are whitespace as code points.
        for value in ["voilà", "Å", "été"] {
            assert_eq!(
                run_json(&format!(r#"{{"password": {value} , "a":1}}"#)),
                r#"{"password": <JSON_1> , "a":1}"#
            );
        }
    }

    // --- Smaller detector fixes ---

    #[test]
    fn http_header_does_not_run_on_to_the_next_line() {
        let input = "Authorization:\r\nHost: internal\r\n";
        let out = run(
            input,
            vec![step(
                "header",
                serde_json::json!({ "names": ["Authorization"] }),
            )],
        );
        assert_eq!(out, input);
    }

    #[test]
    fn url_covers_any_scheme() {
        for url in [
            "postgres://u:p@h/db",
            "ws://a/b",
            "HTTPS://A.com/x",
            "https://a.com",
        ] {
            assert_eq!(run_one("url", &format!("see {url} ok")), "see <URL_1> ok");
        }
    }

    #[test]
    fn hostname_leaves_file_names_but_not_hosts() {
        let files = "main.rs app.log com.example.log config.json";
        assert_eq!(run_one("hostname", files), files);
        assert_eq!(
            run_one("hostname", "b92.rs db.corp.internal https://main.rs"),
            "<HOSTNAME_1> <HOSTNAME_2> https://<HOSTNAME_3>"
        );
    }

    #[test]
    fn base64_includes_the_padding() {
        assert_eq!(
            run_one("base64", "x SGVsbG8gd29ybGQgdGhpcyBpcw== y"),
            "x <BASE64_1> y"
        );
    }

    #[test]
    fn tokens_never_repeat_text_from_the_input() {
        assert_eq!(
            run_one("email", "<EMAIL_1> bob@x.com"),
            "<EMAIL_1> <EMAIL_2>"
        );
    }

    // --- Reporting ---

    fn issues_for(step_type: &str, config: serde_json::Value) -> serde_json::Value {
        let mut engine = Engine::new();
        let out = engine
            .run_pipeline("text", &pipeline(vec![step(step_type, config)]))
            .unwrap();
        assert_eq!(out, "text");
        serde_json::from_str(&engine.get_issues_json()).unwrap()
    }

    #[test]
    fn steps_that_cannot_run_are_reported() {
        for (step_type, config, severity, text) in [
            (
                "regex",
                serde_json::json!({ "pattern": "([open" }),
                "error",
                "unclosed",
            ),
            (
                "regex",
                serde_json::json!({ "pattern": "(?<=a)b" }),
                "error",
                "look-behind",
            ),
            ("emial", serde_json::json!({}), "error", "emial"),
            ("regex", serde_json::json!({}), "warning", "pattern"),
            ("replace", serde_json::json!({}), "warning", "text to find"),
            (
                "jsonKey",
                serde_json::json!({ "keys": [] }),
                "warning",
                "JSON key",
            ),
            ("header", serde_json::json!({}), "warning", "header"),
            (
                "queryParam",
                serde_json::json!({}),
                "warning",
                "URL parameter",
            ),
            (
                "partialMask",
                serde_json::json!({}),
                "warning",
                "end offset",
            ),
        ] {
            let issues = issues_for(step_type, config);
            assert_eq!(issues[0]["step_id"], "s1");
            assert_eq!(issues[0]["severity"], severity, "{issues}");
            let message = issues[0]["message"].as_str().unwrap();
            assert!(message.contains(text), "{message}");
        }
        assert_eq!(
            issues_for("email", serde_json::json!({})),
            serde_json::json!([])
        );
    }

    #[test]
    fn list_settings_accept_a_comma_separated_string() {
        let out = run(
            r#"{"password":"a","pin":1}"#,
            vec![step(
                "json_key",
                serde_json::json!({ "keys": "password, pin" }),
            )],
        );
        assert_eq!(out, r#"{"password":"<JSON_1>","pin":<JSON_2>}"#);
    }

    #[test]
    fn the_map_says_how_and_where_a_masked_value_appears() {
        let (_, map) = run_with_map(
            "first\nbob@x.com\nx\nbob@x.com",
            vec![step("email", serde_json::json!({ "mode": "mask" }))],
        );
        let entry = map["canonical"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(entry["replacements"], serde_json::json!(["*********"]));
        assert_eq!(entry["output_lines"], serde_json::json!([2, 4]));
    }
}
