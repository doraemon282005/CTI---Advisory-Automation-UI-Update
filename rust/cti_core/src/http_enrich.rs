use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use reqwest::Client;
use tokio::runtime::Runtime;
use tokio::sync::{Mutex, Semaphore};
use url::Url;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const USER_AGENT: &str = "Mozilla/5.0 (CTI Advisory Surveillance)";

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize tokio runtime")
    })
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

fn validate_url(raw: &str, allow_private: bool) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty URL".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Malformed URL: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("Unsupported URL scheme '{scheme}'"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .to_ascii_lowercase();
    if !allow_private {
        if host == "localhost" || host == "localhost.localdomain" || host.ends_with(".local") {
            return Err(format!("Localhost/local hostnames blocked ({host})"));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_disallowed_ip(ip) {
                return Err(format!("Private/loopback IP blocked ({host})"));
            }
        }
    }
    Ok(parsed)
}

#[derive(Clone, Debug)]
pub struct FetchResult {
    pub url: String,
    pub final_url: String,
    pub status_code: u16,
    pub ok: bool,
    pub body: String,
    pub error: String,
}

async fn enforce_host_pace(
    host_locks: &Arc<Mutex<HashMap<String, Instant>>>,
    host: &str,
    min_delay: Duration,
) {
    if min_delay.is_zero() {
        return;
    }
    let sleep_for = {
        let mut map = host_locks.lock().await;
        let now = Instant::now();
        let next_allowed = map
            .get(host)
            .map(|&prev| prev + min_delay)
            .unwrap_or(now);
        if next_allowed > now {
            map.insert(host.to_string(), next_allowed);
            Some(next_allowed - now)
        } else {
            map.insert(host.to_string(), now);
            None
        }
    };
    if let Some(dur) = sleep_for {
        tokio::time::sleep(dur).await;
    }
}

async fn fetch_single_with_retries(
    client: &Client,
    url: String,
    extra_headers: Option<&[(String, String)]>,
    host_locks: &Arc<Mutex<HashMap<String, Instant>>>,
    min_delay: Duration,
    allow_private: bool,
) -> FetchResult {
    let parsed = match validate_url(&url, allow_private) {
        Ok(u) => u,
        Err(reason) => {
            return FetchResult {
                url,
                final_url: String::new(),
                status_code: 0,
                ok: false,
                body: String::new(),
                error: reason,
            };
        }
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let retry_delays = [Duration::from_secs(1), Duration::from_secs(2)];
    let mut last_err = String::new();
    let mut last_status = 0u16;

    for attempt in 0..=retry_delays.len() {
        enforce_host_pace(host_locks, &host, min_delay).await;
        let mut req = client.get(parsed.as_str()).header("User-Agent", USER_AGENT);
        if let Some(hdrs) = extra_headers {
            for (k, v) in hdrs {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                last_status = status;
                let final_url = resp.url().to_string();
                if let Err(reason) = validate_url(&final_url, allow_private) {
                    return FetchResult {
                        url,
                        final_url,
                        status_code: status,
                        ok: false,
                        body: String::new(),
                        error: format!("Redirect blocked: {reason}"),
                    };
                }
                if status == 429 || status >= 500 {
                    last_err = format!("HTTP {status}");
                    if attempt < retry_delays.len() {
                        tokio::time::sleep(retry_delays[attempt]).await;
                        continue;
                    }
                    return FetchResult {
                        url,
                        final_url,
                        status_code: status,
                        ok: false,
                        body: String::new(),
                        error: last_err,
                    };
                }
                match resp.bytes().await {
                    Ok(bytes) => {
                        let slice = if bytes.len() > MAX_BODY_BYTES {
                            &bytes[..MAX_BODY_BYTES]
                        } else {
                            &bytes[..]
                        };
                        let body = String::from_utf8_lossy(slice).into_owned();
                        let ok = (200..300).contains(&status);
                        return FetchResult {
                            url,
                            final_url,
                            status_code: status,
                            ok,
                            body,
                            error: if ok {
                                String::new()
                            } else {
                                format!("HTTP {status}")
                            },
                        };
                    }
                    Err(e) => {
                        last_err = format!("Read body failed: {e}");
                    }
                }
            }
            Err(e) => {
                last_err = format!("Request failed: {e}");
            }
        }
        if attempt < retry_delays.len() {
            tokio::time::sleep(retry_delays[attempt]).await;
        }
    }

    FetchResult {
        url,
        final_url: String::new(),
        status_code: last_status,
        ok: false,
        body: String::new(),
        error: last_err,
    }
}

pub fn fetch_urls_concurrent(
    urls: Vec<String>,
    timeout_secs: f64,
    concurrency: usize,
    per_host_delay_ms: u64,
    allow_private: bool,
) -> Result<Vec<FetchResult>, String> {
    let client = Client::builder()
        .use_rustls_tls()
        .danger_accept_invalid_certs(false)
        .timeout(Duration::from_secs_f64(timeout_secs.max(1.0)))
        .build()
        .map_err(|e| format!("Failed building TLS client: {e}"))?;

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let host_locks: Arc<Mutex<HashMap<String, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let min_delay = Duration::from_millis(per_host_delay_ms);

    let results = runtime().block_on(async move {
        let mut handles = Vec::with_capacity(urls.len());
        for (idx, u) in urls.into_iter().enumerate() {
            let permit = sem.clone().acquire_owned().await.unwrap();
            let c = client.clone();
            let locks = host_locks.clone();
            handles.push(tokio::spawn(async move {
                let _p = permit;
                let res = fetch_single_with_retries(&c, u, None, &locks, min_delay, allow_private).await;
                (idx, res)
            }));
        }
        let mut indexed: Vec<(usize, FetchResult)> = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(item) = h.await {
                indexed.push(item);
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, r)| r).collect()
    });
    Ok(results)
}

#[derive(Clone, Debug)]
pub struct NvdBatchItem {
    pub cve_id: String,
    pub ok: bool,
    pub json_text: String,
    pub error: String,
}

pub fn fetch_nvd_batch(
    cve_ids: Vec<String>,
    nvd_url: &str,
    api_key: &str,
    timeout_secs: f64,
    pacing_ms: Option<u64>,
) -> Result<Vec<NvdBatchItem>, String> {
    let client = Client::builder()
        .use_rustls_tls()
        .danger_accept_invalid_certs(false)
        .timeout(Duration::from_secs_f64(timeout_secs.max(1.0)))
        .build()
        .map_err(|e| format!("Failed building TLS client: {e}"))?;

    let delay_ms = pacing_ms.unwrap_or_else(|| if api_key.trim().is_empty() { 6500 } else { 700 });
    let min_delay = Duration::from_millis(delay_ms);
    let host_locks: Arc<Mutex<HashMap<String, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let headers: Vec<(String, String)> = if api_key.trim().is_empty() {
        Vec::new()
    } else {
        vec![("apiKey".to_string(), api_key.to_string())]
    };

    let base = nvd_url.to_string();
    let results = runtime().block_on(async move {
        let mut out = Vec::with_capacity(cve_ids.len());
        let mut consecutive_failures = 0usize;
        for cve in cve_ids {
            let clean = cve.trim().to_uppercase();
            if clean.is_empty() {
                continue;
            }
            if consecutive_failures >= 3 {
                out.push(NvdBatchItem {
                    cve_id: clean,
                    ok: false,
                    json_text: String::new(),
                    error: "Skipped after 3 consecutive NVD failures".to_string(),
                });
                continue;
            }
            let target = match Url::parse_with_params(&base, &[("cveId", clean.as_str())]) {
                Ok(u) => u.to_string(),
                Err(e) => {
                    out.push(NvdBatchItem {
                        cve_id: clean,
                        ok: false,
                        json_text: String::new(),
                        error: format!("Invalid NVD URL: {e}"),
                    });
                    continue;
                }
            };
            let res = fetch_single_with_retries(
                &client,
                target,
                Some(&headers),
                &host_locks,
                min_delay,
                true,
            )
            .await;
            if res.ok {
                consecutive_failures = 0;
            } else {
                consecutive_failures += 1;
            }
            out.push(NvdBatchItem {
                cve_id: clean,
                ok: res.ok,
                json_text: res.body,
                error: res.error,
            });
        }
        out
    });
    Ok(results)
}
