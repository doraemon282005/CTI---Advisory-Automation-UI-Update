use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};

const CONTEXT_WINDOW: usize = 200;

static SIGNAL_NO_F5_RE: OnceLock<Regex> = OnceLock::new();
static F5_K_LINE_RE: OnceLock<Regex> = OnceLock::new();
static CVE_RE: OnceLock<Regex> = OnceLock::new();
static BROWSER_EXTENSION_RE: OnceLock<Regex> = OnceLock::new();
static NON_SECURITY_RE: OnceLock<Regex> = OnceLock::new();
static TELECOM_CONTEXT_RE: OnceLock<Regex> = OnceLock::new();
static DIGIT_RE: OnceLock<Regex> = OnceLock::new();
static ALPHA_RE: OnceLock<Regex> = OnceLock::new();

fn signal_no_f5_re() -> &'static Regex {
    SIGNAL_NO_F5_RE.get_or_init(|| {
        RegexBuilder::new(
            concat!(
                r"\b(?:vulnerability\s+updates|critical\s+patch|denial\s+of\s+service|privilege\s+escalation|",
                r"security\s+advisory|security\s+update|security\s+alert|vulnerabilities|vulnerability|",
                r"exploited|exploits|exploit|patched|patches|patch|zero-day|0-day|injection|overflow|",
                r"bulletin|bypass|flaws|flaw|psirt|cert|cve|rce|dos)\b",
                r"|\bcve-\d{4}-\d+\b",
                r"|cisco-sa-[\w-]+|RHSA-\d{4}:\d+|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|DSA-\d+-\d+|USN-\d+-\d+",
                r"|ZDI-\d{2}-\d+|JSA\d{4,6}|MS\d{2}-\d{3}|ADV\d{6}|FG-IR-\d{2}-\d+|PAN-SA-\d{4}-\d+|VMSA-\d{4}-\d+",
                r"|ICSA-\d{2}-\d{3}-\d{2}"
            )
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

fn f5_k_line_re() -> &'static Regex {
    F5_K_LINE_RE.get_or_init(|| {
        RegexBuilder::new(r"(?m)K\d{6,9}\b.*\bF5\b")
            .case_insensitive(true)
            .build()
            .unwrap()
    })
}

fn cve_re() -> &'static Regex {
    CVE_RE.get_or_init(|| RegexBuilder::new(r"\bcve-\d{4}-\d{4,}\b").case_insensitive(true).build().unwrap())
}

fn browser_extension_re() -> &'static Regex {
    BROWSER_EXTENSION_RE.get_or_init(|| {
        RegexBuilder::new(
            r"\b(?:chrome|browser|edge|firefox)\s+(?:extension|extensions|addon|addons|add-on|add-ons|web\s+store)\b",
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

fn non_security_re() -> &'static Regex {
    NON_SECURITY_RE.get_or_init(|| {
        RegexBuilder::new(
            r"\b(?:new\s+feature|launches|updated\s+its|allows\s+it\s+to\s+read|open\s+tabs|web\s+pages|data\s+center|gpu|gpus\s+sit\s+idle|earnings\s+report|layoffs|lawsuit|court\s+case|startup\s+claims)\b",
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

fn telecom_context_re() -> &'static Regex {
    TELECOM_CONTEXT_RE.get_or_init(|| {
        RegexBuilder::new(r"\b(?:telecom|operator|carrier|mobile|wireless|network|cellular)\b")
            .case_insensitive(true)
            .build()
            .unwrap()
    })
}

fn digit_re() -> &'static Regex {
    DIGIT_RE.get_or_init(|| Regex::new(r"\d").unwrap())
}

fn alpha_re() -> &'static Regex {
    ALPHA_RE.get_or_init(|| Regex::new(r"[A-Za-z]").unwrap())
}

pub fn has_security_signal(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    signal_no_f5_re().is_match(text) || f5_k_line_re().is_match(text)
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Collapse arbitrary whitespace runs into a single ASCII `' '` while tracking
/// byte offsets back into `orig`.
fn collapse_ws_with_spans(orig: &str) -> (String, Vec<(usize, usize)>) {
    let mut collapsed = String::with_capacity(orig.len());
    // maps each byte index in collapsed to (orig_byte_start, orig_byte_end)
    let mut byte_map: Vec<(usize, usize)> = Vec::with_capacity(orig.len());
    let mut in_ws = false;
    let mut ws_start = 0usize;
    let mut ws_end = 0usize;

    for (b_idx, ch) in orig.char_indices() {
        let ch_len = ch.len_utf8();
        if ch.is_whitespace() {
            if !in_ws {
                in_ws = true;
                ws_start = b_idx;
            }
            ws_end = b_idx + ch_len;
        } else {
            if in_ws {
                collapsed.push(' ');
                byte_map.push((ws_start, ws_end));
                in_ws = false;
            }
            collapsed.push(ch);
            for k in 0..ch_len {
                byte_map.push((b_idx + k, b_idx + k + 1));
            }
        }
    }
    if in_ws {
        collapsed.push(' ');
        byte_map.push((ws_start, ws_end));
    }
    (collapsed, byte_map)
}

fn check_boundary(orig: &str, orig_start: usize, orig_end: usize, allow_hyphen: bool) -> bool {
    let prev_ok = match orig[..orig_start].chars().next_back() {
        None => true,
        Some(c) => !(is_word_char(c) || (allow_hyphen && c == '-')),
    };
    let next_ok = match orig[orig_end..].chars().next() {
        None => true,
        Some(c) => !(is_word_char(c) || (allow_hyphen && c == '-')),
    };
    prev_ok && next_ok
}

fn char_window_slice(text: &str, byte_start: usize, byte_end: usize, pad_chars: usize) -> &str {
    let prefix_chars = text[..byte_start].chars().count();
    let span_chars = text[byte_start..byte_end].chars().count();
    let total_chars = prefix_chars + span_chars + text[byte_end..].chars().count();
    let c_start = prefix_chars.saturating_sub(pad_chars);
    let c_end = (prefix_chars + span_chars + pad_chars).min(total_chars);

    let mut b_start = 0usize;
    let mut b_end = text.len();
    for (ci, (bi, ch)) in text.char_indices().enumerate() {
        if ci == c_start {
            b_start = bi;
        }
        if ci + 1 == c_end {
            b_end = bi + ch.len_utf8();
            break;
        }
    }
    if c_end == 0 {
        b_end = 0;
    }
    &text[b_start..b_end]
}

#[derive(Clone, Debug)]
pub struct AppEntry {
    pub name: String,
    pub vendor: String,
    pub domain: String,
    pub version: String,
    pub criticality: String,
}

#[derive(Clone, Debug)]
pub struct InventoryHit {
    pub app_name: String,
    pub vendor: String,
    pub domain: String,
    pub version: String,
    pub criticality: String,
    pub matched_term: String,
    pub matched_location: String,
}

pub struct InventoryAcMatcher {
    ac: Option<AhoCorasick>,
    patterns: Vec<String>,
    term_to_app: HashMap<String, AppEntry>,
}

impl InventoryAcMatcher {
    pub fn new(items: Vec<(String, AppEntry)>) -> Self {
        let mut term_to_app: HashMap<String, AppEntry> = HashMap::new();
        for (term, app) in items {
            let key = collapse_ws_with_spans(&term).0.trim().to_lowercase();
            if key.is_empty() {
                continue;
            }
            term_to_app.insert(key, app);
        }
        let mut patterns: Vec<String> = term_to_app.keys().cloned().collect();
        patterns.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)
                    .unwrap(),
            )
        };
        Self {
            ac,
            patterns,
            term_to_app,
        }
    }

    pub fn match_article(&self, title: &str, content: &str) -> Vec<InventoryHit> {
        let ac = match &self.ac {
            Some(ac) => ac,
            None => return Vec::new(),
        };
        let full_text = format!("{title}\n{content}");
        if !has_security_signal(&full_text) {
            return Vec::new();
        }
        if browser_extension_re().is_match(title) {
            return Vec::new();
        }
        if browser_extension_re().is_match(content) && !cve_re().is_match(&full_text) {
            return Vec::new();
        }

        let mut seen: HashSet<String> = HashSet::new();
        let mut results: Vec<InventoryHit> = Vec::new();

        for (location, src_text) in [("title", title), ("body_contextual", content)] {
            if src_text.is_empty() {
                continue;
            }
            let (collapsed, bmap) = collapse_ws_with_spans(src_text);
            for mat in ac.find_iter(&collapsed) {
                let s_idx = mat.start();
                let e_idx = mat.end();
                if s_idx >= bmap.len() || e_idx == 0 || e_idx > bmap.len() {
                    continue;
                }
                let orig_start = bmap[s_idx].0;
                let orig_end = bmap[e_idx - 1].1;
                if !check_boundary(src_text, orig_start, orig_end, true) {
                    continue;
                }
                let pat = &self.patterns[mat.pattern().as_usize()];
                let app = match self.term_to_app.get(pat) {
                    Some(a) => a,
                    None => continue,
                };
                if seen.contains(&app.name) {
                    continue;
                }
                if location == "body_contextual" {
                    let window = char_window_slice(src_text, orig_start, orig_end, CONTEXT_WINDOW);
                    if !has_security_signal(window) || non_security_re().is_match(window) {
                        continue;
                    }
                }
                let matched_slice = &src_text[orig_start..orig_end];
                seen.insert(app.name.clone());
                results.push(InventoryHit {
                    app_name: app.name.clone(),
                    vendor: app.vendor.clone(),
                    domain: app.domain.clone(),
                    version: app.version.clone(),
                    criticality: app.criticality.clone(),
                    matched_term: matched_slice.to_string(),
                    matched_location: location.to_string(),
                });
            }
        }
        results
    }
}

pub struct WatchlistAcMatcher {
    ac: Option<AhoCorasick>,
    patterns: Vec<String>,
    lookup: HashMap<String, String>,
    ambiguous_terms: HashSet<String>,
}

impl WatchlistAcMatcher {
    pub fn new(names: Vec<String>, ambiguous_terms: Vec<String>) -> Self {
        let mut lookup: HashMap<String, String> = HashMap::new();
        for n in names {
            let norm = collapse_ws_with_spans(&n).0.trim().to_lowercase();
            if !norm.is_empty() {
                lookup.entry(norm).or_insert(n);
            }
        }
        let mut patterns: Vec<String> = lookup.keys().cloned().collect();
        patterns.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)
                    .unwrap(),
            )
        };
        let amb: HashSet<String> = ambiguous_terms.into_iter().map(|t| t.to_lowercase()).collect();
        Self {
            ac,
            patterns,
            lookup,
            ambiguous_terms: amb,
        }
    }

    pub fn match_text(&self, text: &str) -> Vec<String> {
        let ac = match &self.ac {
            Some(ac) => ac,
            None => return Vec::new(),
        };
        if text.is_empty() {
            return Vec::new();
        }
        let mut found: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let (collapsed, bmap) = collapse_ws_with_spans(text);

        for mat in ac.find_iter(&collapsed) {
            let s_idx = mat.start();
            let e_idx = mat.end();
            if s_idx >= bmap.len() || e_idx == 0 || e_idx > bmap.len() {
                continue;
            }
            let orig_start = bmap[s_idx].0;
            let orig_end = bmap[e_idx - 1].1;
            if !check_boundary(text, orig_start, orig_end, false) {
                continue;
            }
            let matched_slice = &text[orig_start..orig_end];
            let pat = &self.patterns[mat.pattern().as_usize()];
            let name = match self.lookup.get(pat) {
                Some(n) => n,
                None => continue,
            };
            if seen.contains(name) {
                continue;
            }
            let stripped = name.trim();
            if stripped.chars().count() < 3 {
                if stripped.eq_ignore_ascii_case("du") {
                    let window = char_window_slice(text, orig_start, orig_end, 48);
                    if !telecom_context_re().is_match(window) {
                        continue;
                    }
                } else if !(digit_re().is_match(stripped)
                    && alpha_re().is_match(stripped)
                    && matched_slice == stripped)
                {
                    continue;
                }
            } else if !stripped.contains(' ') && self.ambiguous_terms.contains(&stripped.to_lowercase()) {
                if matched_slice != stripped.to_uppercase() {
                    continue;
                }
            }
            seen.insert(name.clone());
            found.push(name.clone());
        }
        found
    }
}
