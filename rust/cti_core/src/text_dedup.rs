use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

use md5::{Digest, Md5};
use regex::Regex;
use url::form_urlencoded;
use url::Url;

static STOP_WORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();
static TRACKING_PARAMS: OnceLock<HashSet<&'static str>> = OnceLock::new();
static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
static TITLE_SUFFIX_RE: OnceLock<Regex> = OnceLock::new();
static WS_RE: OnceLock<Regex> = OnceLock::new();
static AMP_PATH_RE: OnceLock<Regex> = OnceLock::new();

fn stop_words() -> &'static HashSet<&'static str> {
    STOP_WORDS.get_or_init(|| {
        [
            "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "in",
            "into", "is", "it", "its", "of", "on", "or", "that", "the", "their", "this", "to",
            "was", "were", "will", "with", "can", "could", "may", "new", "also", "been", "after",
            "before", "which", "who", "what", "about", "over", "than", "then", "they", "them",
            "these", "those", "via", "not", "but", "all", "any", "more", "said", "says", "today",
            "week", "using", "used", "use", "allow", "allows", "attacker", "attackers", "users",
            "user", "versions", "version", "update", "updates", "security", "vulnerability",
            "vulnerabilities", "flaw", "flaws", "issue", "issues", "affected", "affects",
            "affect",
        ]
        .into_iter()
        .collect()
    })
}

fn tracking_params() -> &'static HashSet<&'static str> {
    TRACKING_PARAMS.get_or_init(|| {
        [
            "utm_source",
            "utm_medium",
            "utm_campaign",
            "utm_term",
            "utm_content",
            "utm_id",
            "fbclid",
            "gclid",
            "mc_cid",
            "mc_eid",
            "ref",
            "rss",
            "feed",
            "_hsenc",
            "_hsmi",
            "ocid",
        ]
        .into_iter()
        .collect()
    })
}

fn token_re() -> &'static Regex {
    TOKEN_RE.get_or_init(|| {
        Regex::new(r"cve-\d{4}-\d+|[a-z0-9][a-z0-9._+-]*[a-z0-9]|[a-z0-9]").unwrap()
    })
}

fn title_suffix_re() -> &'static Regex {
    TITLE_SUFFIX_RE.get_or_init(|| {
        Regex::new(r"\s*[|\x{2013}\x{2014}-]\s*(?:[A-Z][\w.&' ]{2,40})\s*$").unwrap()
    })
}

fn ws_re() -> &'static Regex {
    WS_RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

fn amp_path_re() -> &'static Regex {
    AMP_PATH_RE.get_or_init(|| Regex::new(r"/amp/?$").unwrap())
}

pub fn canonical_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let parsed = match Url::parse(trimmed) {
        Ok(u) => u,
        Err(_) => return trimmed.to_lowercase(),
    };
    let mut host = parsed.host_str().unwrap_or("").to_lowercase();
    if let Some(rest) = host.strip_prefix("www.") {
        host = rest.to_string();
    }
    if let Some(rest) = host.strip_prefix("amp.") {
        host = rest.to_string();
    }
    let raw_path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let amp_stripped = amp_path_re().replace(raw_path, "/");
    let path_trimmed = amp_stripped.trim_end_matches('/');
    let final_path = if path_trimmed.is_empty() {
        "/"
    } else {
        path_trimmed
    };

    let track = tracking_params();
    let mut pairs: Vec<(String, String)> = form_urlencoded::parse(
        parsed.query().unwrap_or("").as_bytes(),
    )
    .filter(|(k, _)| !track.contains(k.to_lowercase().as_str()))
    .map(|(k, v)| (k.into_owned(), v.into_owned()))
    .collect();
    pairs.sort();

    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in &pairs {
        ser.append_pair(k, v);
    }
    let query = ser.finish();
    if query.is_empty() {
        format!("https://{host}{final_path}")
    } else {
        format!("https://{host}{final_path}?{query}")
    }
}

pub fn normalize_title(title: &str) -> String {
    let collapsed = ws_re().replace_all(title, " ").trim().to_string();
    let stripped = title_suffix_re().replace(&collapsed, "").to_string();
    if stripped.chars().count() >= 15 {
        stripped
    } else {
        collapsed
    }
}

pub fn tokenize(text: &str, drop_stop_words: bool) -> Vec<String> {
    let lower = text.to_lowercase();
    let sw = stop_words();
    let mut out = Vec::new();
    for m in token_re().find_iter(&lower) {
        let tok = m.as_str();
        if drop_stop_words && (sw.contains(tok) || tok.chars().count() <= 1) {
            continue;
        }
        out.push(tok.to_string());
    }
    out
}

pub fn simhash(text: &str, bits: usize) -> u64 {
    let bits = if bits == 0 || bits > 64 { 64 } else { bits };
    let tokens = tokenize(text, true);
    let shingles: Vec<String> = if tokens.len() < 3 {
        tokens
    } else {
        tokens
            .windows(3)
            .map(|w| format!("{} {} {}", w[0], w[1], w[2]))
            .collect()
    };
    if shingles.is_empty() {
        return 0;
    }
    let mut vector = vec![0i32; bits];
    for sh in &shingles {
        let mut hasher = Md5::new();
        hasher.update(sh.as_bytes());
        let digest = hasher.finalize();
        // First 8 bytes as big-endian u64 equals int(hexdigest[:16], 16)
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        let h = u64::from_be_bytes(bytes);
        for (i, slot) in vector.iter_mut().enumerate() {
            if ((h >> i) & 1) == 1 {
                *slot += 1;
            } else {
                *slot -= 1;
            }
        }
    }
    let mut out: u64 = 0;
    for (i, &v) in vector.iter().enumerate() {
        if v > 0 {
            out |= 1u64 << i;
        }
    }
    out
}

pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

pub fn split_sentences(text: &str) -> Vec<String> {
    let collapsed = ws_re().replace_all(text, " ").trim().to_string();
    if collapsed.is_empty() {
        return Vec::new();
    }
    let chars: Vec<(usize, char)> = collapsed.char_indices().collect();
    let mut parts: Vec<String> = Vec::new();
    let mut last_split = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        let (_, ch) = chars[i];
        if (ch == '.' || ch == '!' || ch == '?') && i + 1 < chars.len() {
            let mut j = i + 1;
            if chars[j].1.is_whitespace() {
                while j < chars.len() && chars[j].1.is_whitespace() {
                    j += 1;
                }
                if j < chars.len() {
                    let next_ch = chars[j].1;
                    if next_ch.is_ascii_uppercase()
                        || next_ch.is_ascii_digit()
                        || next_ch == '"'
                        || next_ch == '\''
                        || next_ch == '('
                    {
                        let end_byte = chars[i + 1].0;
                        let seg = collapsed[last_split..end_byte].trim();
                        if !seg.is_empty() {
                            parts.push(seg.to_string());
                        }
                        last_split = chars[j].0;
                        i = j;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    let tail = collapsed[last_split..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn jaccard_sets(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

pub fn unique_sentences(sentences: Vec<String>, threshold: f64) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<BTreeSet<String>> = Vec::new();
    for s in sentences {
        let toks: BTreeSet<String> = tokenize(&s, false).into_iter().collect();
        if toks.is_empty() {
            continue;
        }
        if seen.iter().any(|t| jaccard_sets(&toks, t) >= threshold) {
            continue;
        }
        seen.push(toks);
        out.push(s);
    }
    out
}

pub fn merge_unique_sentences(existing: &str, incoming: &str, max_words: Option<usize>) -> String {
    let mut base = split_sentences(existing);
    let mut base_tokens: Vec<BTreeSet<String>> = base
        .iter()
        .map(|s| tokenize(s, true).into_iter().collect())
        .collect();
    for sentence in split_sentences(incoming) {
        let toks: BTreeSet<String> = tokenize(&sentence, true).into_iter().collect();
        if toks.is_empty() {
            continue;
        }
        if base_tokens
            .iter()
            .any(|bt| jaccard_sets(&toks, bt) >= 0.6 || toks.is_subset(bt))
        {
            continue;
        }
        base.push(sentence);
        base_tokens.push(toks);
    }
    let text = base.join(" ");
    if let Some(limit) = max_words {
        if limit > 0 {
            let words: Vec<&str> = text.split_whitespace().collect();
            if words.len() > limit {
                return format!("{} \u{2026}", words[..limit].join(" "));
            }
        }
    }
    text
}

pub fn article_sentence_overlap(content_a: &str, content_b: &str) -> f64 {
    fn sentence_sets(content: &str) -> Vec<BTreeSet<String>> {
        split_sentences(content)
            .into_iter()
            .filter_map(|s| {
                let toks: BTreeSet<String> = tokenize(&s, true).into_iter().collect();
                if toks.len() >= 5 {
                    Some(toks)
                } else {
                    None
                }
            })
            .collect()
    }
    let sa = sentence_sets(content_a);
    let sb = sentence_sets(content_b);
    if sa.is_empty() || sb.is_empty() {
        return 0.0;
    }
    let (small, large) = if sa.len() <= sb.len() {
        (&sa, &sb)
    } else {
        (&sb, &sa)
    };
    let mut hits = 0usize;
    for s in small {
        let matched = large.iter().any(|t| {
            let inter = s.intersection(t).count();
            inter >= 5 && jaccard_sets(s, t) >= 0.8
        });
        if matched {
            hits += 1;
        }
    }
    hits as f64 / small.len() as f64
}
