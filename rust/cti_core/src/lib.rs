use std::collections::HashMap;

use pyo3::prelude::*;
use pyo3::types::PyDict;

pub mod http_enrich;
pub mod stage1_match;
pub mod text_dedup;

#[pyfunction]
fn canonical_url(url: &str) -> String {
    text_dedup::canonical_url(url)
}

#[pyfunction]
fn normalize_title(title: &str) -> String {
    text_dedup::normalize_title(title)
}

#[pyfunction]
#[pyo3(signature = (text, drop_stop_words=true))]
fn tokenize(text: &str, drop_stop_words: bool) -> Vec<String> {
    text_dedup::tokenize(text, drop_stop_words)
}

#[pyfunction]
#[pyo3(signature = (text, bits=64))]
fn simhash(text: &str, bits: usize) -> u64 {
    text_dedup::simhash(text, bits)
}

#[pyfunction]
fn hamming(a: u64, b: u64) -> u32 {
    text_dedup::hamming(a, b)
}

#[pyfunction]
fn split_sentences(text: &str) -> Vec<String> {
    text_dedup::split_sentences(text)
}

#[pyfunction]
#[pyo3(signature = (sentences, threshold=0.85))]
fn unique_sentences(sentences: Vec<String>, threshold: f64) -> Vec<String> {
    text_dedup::unique_sentences(sentences, threshold)
}

#[pyfunction]
#[pyo3(signature = (existing, incoming, max_words=None))]
fn merge_unique_sentences(existing: &str, incoming: &str, max_words: Option<usize>) -> String {
    text_dedup::merge_unique_sentences(existing, incoming, max_words)
}

#[pyfunction]
fn article_sentence_overlap(content_a: &str, content_b: &str) -> f64 {
    text_dedup::article_sentence_overlap(content_a, content_b)
}

#[pyfunction]
fn rust_backend_info() -> &'static str {
    "cti_core 0.1.0"
}

#[pyfunction]
fn has_security_signal(text: &str) -> bool {
    stage1_match::has_security_signal(text)
}

#[pyclass]
struct Stage1InventoryMatcher {
    inner: stage1_match::InventoryAcMatcher,
}

#[pymethods]
impl Stage1InventoryMatcher {
    #[new]
    fn new(term_records: Vec<(String, HashMap<String, String>)>) -> Self {
        let items = term_records
            .into_iter()
            .map(|(term, d)| {
                let entry = stage1_match::AppEntry {
                    name: d.get("name").cloned().unwrap_or_default(),
                    vendor: d.get("vendor").cloned().unwrap_or_default(),
                    domain: d.get("domain").cloned().unwrap_or_default(),
                    version: d.get("version").cloned().unwrap_or_default(),
                    criticality: d.get("criticality").cloned().unwrap_or_default(),
                };
                (term, entry)
            })
            .collect();
        Self {
            inner: stage1_match::InventoryAcMatcher::new(items),
        }
    }

    #[pyo3(signature = (title, content=""))]
    fn match_article(&self, py: Python<'_>, title: &str, content: &str) -> PyResult<Vec<Py<PyDict>>> {
        let hits = self.inner.match_article(title, content);
        let mut out = Vec::with_capacity(hits.len());
        for hit in hits {
            let d = PyDict::new_bound(py);
            d.set_item("app_name", hit.app_name)?;
            d.set_item("vendor", hit.vendor)?;
            d.set_item("domain", hit.domain)?;
            d.set_item("version", hit.version)?;
            d.set_item("criticality", hit.criticality)?;
            d.set_item("matched_term", hit.matched_term)?;
            d.set_item("matched_location", hit.matched_location)?;
            out.push(d.unbind());
        }
        Ok(out)
    }
}

#[pyclass]
struct Stage1WatchlistMatcher {
    inner: stage1_match::WatchlistAcMatcher,
}

#[pymethods]
impl Stage1WatchlistMatcher {
    #[new]
    fn new(names: Vec<String>, ambiguous_terms: Vec<String>) -> Self {
        Self {
            inner: stage1_match::WatchlistAcMatcher::new(names, ambiguous_terms),
        }
    }

    fn match_text(&self, text: &str) -> Vec<String> {
        self.inner.match_text(text)
    }
}

#[pyfunction]
#[pyo3(signature = (urls, timeout_secs=8.0, concurrency=8, per_host_delay_ms=100, allow_private=false))]
fn fetch_urls_concurrent(
    py: Python<'_>,
    urls: Vec<String>,
    timeout_secs: f64,
    concurrency: usize,
    per_host_delay_ms: u64,
    allow_private: bool,
) -> PyResult<Vec<Py<PyDict>>> {
    let rows = py
        .allow_threads(|| {
            http_enrich::fetch_urls_concurrent(
                urls,
                timeout_secs,
                concurrency,
                per_host_delay_ms,
                allow_private,
            )
        })
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let d = PyDict::new_bound(py);
        d.set_item("url", r.url)?;
        d.set_item("final_url", r.final_url)?;
        d.set_item("status_code", r.status_code)?;
        d.set_item("ok", r.ok)?;
        d.set_item("body", r.body)?;
        d.set_item("error", r.error)?;
        out.push(d.unbind());
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (cve_ids, nvd_url="https://services.nvd.nist.gov/rest/json/cves/2.0", api_key="", timeout_secs=10.0, pacing_ms=None))]
fn fetch_nvd_batch(
    py: Python<'_>,
    cve_ids: Vec<String>,
    nvd_url: &str,
    api_key: &str,
    timeout_secs: f64,
    pacing_ms: Option<u64>,
) -> PyResult<Vec<Py<PyDict>>> {
    let nvd_url_owned = nvd_url.to_string();
    let api_key_owned = api_key.to_string();
    let rows = py
        .allow_threads(|| {
            http_enrich::fetch_nvd_batch(cve_ids, &nvd_url_owned, &api_key_owned, timeout_secs, pacing_ms)
        })
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let d = PyDict::new_bound(py);
        d.set_item("cve_id", r.cve_id)?;
        d.set_item("ok", r.ok)?;
        d.set_item("json_text", r.json_text)?;
        d.set_item("error", r.error)?;
        out.push(d.unbind());
    }
    Ok(out)
}

#[pymodule]
fn cti_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(rust_backend_info, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_url, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_title, m)?)?;
    m.add_function(wrap_pyfunction!(tokenize, m)?)?;
    m.add_function(wrap_pyfunction!(simhash, m)?)?;
    m.add_function(wrap_pyfunction!(hamming, m)?)?;
    m.add_function(wrap_pyfunction!(split_sentences, m)?)?;
    m.add_function(wrap_pyfunction!(unique_sentences, m)?)?;
    m.add_function(wrap_pyfunction!(merge_unique_sentences, m)?)?;
    m.add_function(wrap_pyfunction!(article_sentence_overlap, m)?)?;
    m.add_function(wrap_pyfunction!(has_security_signal, m)?)?;
    m.add_function(wrap_pyfunction!(fetch_urls_concurrent, m)?)?;
    m.add_function(wrap_pyfunction!(fetch_nvd_batch, m)?)?;
    m.add_class::<Stage1InventoryMatcher>()?;
    m.add_class::<Stage1WatchlistMatcher>()?;
    Ok(())
}
