use base64::Engine;
use url::Url;

const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "yclid",
    "igshid",
    "ref_src",
    "ref_url",
    "spm",
    "ved",
    "usg",
    "ei",
];

/// Unwraps search-engine redirect wrappers:
/// - `bing.com/ck/a` (`u=a1<urlsafe-base64>`)
/// - `google.com/url` (`q=` or `url=`)
/// - `duckduckgo.com/l/` (`uddg=`)
/// Then canonicalizes URLs (strips `utm_*`, `fbclid`, `gclid`, fragments, trailing slashes).
pub fn unwrap_and_canonicalize(raw: &str, base: Option<&str>) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut current = match Url::parse(trimmed) {
        Ok(u) => u,
        Err(_) => {
            let b = base.and_then(|s| Url::parse(s).ok())?;
            b.join(trimmed).ok()?
        }
    };

    // Unwrap up to 3 layers of search redirect wrappers
    for _ in 0..3 {
        let host = current.host_str().unwrap_or("").to_ascii_lowercase();
        let path = current.path().to_ascii_lowercase();

        // Bing redirect wrapper: /ck/a?...&u=a1<base64url>
        if host.ends_with("bing.com") && path.starts_with("/ck/a") {
            if let Some(u_val) = current
                .query_pairs()
                .find(|(k, _)| k == "u")
                .map(|(_, v)| v.into_owned())
            {
                let b64_part = u_val.strip_prefix("a1").unwrap_or(&u_val);
                if let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(b64_part.trim_end_matches('='))
                {
                    if let Ok(s) = String::from_utf8(decoded) {
                        if let Ok(next) = Url::parse(&s) {
                            current = next;
                            continue;
                        }
                    }
                }
            }
        }

        // Google redirect wrapper: /url?q=... or /url?url=...
        if host.contains("google.") && path == "/url" {
            if let Some(target) = current
                .query_pairs()
                .find(|(k, _)| k == "q" || k == "url")
                .map(|(_, v)| v.into_owned())
            {
                if let Ok(next) = Url::parse(&target) {
                    current = next;
                    continue;
                }
            }
        }

        // DuckDuckGo redirect wrapper: /l/?uddg=...
        if host.ends_with("duckduckgo.com") && path.starts_with("/l/") {
            if let Some(target) = current
                .query_pairs()
                .find(|(k, _)| k == "uddg")
                .map(|(_, v)| v.into_owned())
            {
                if let Ok(next) = Url::parse(&target) {
                    current = next;
                    continue;
                }
            }
        }

        break;
    }

    if current.scheme() != "http" && current.scheme() != "https" {
        return None;
    }

    canonicalize_url(current)
}

pub fn canonicalize_url(mut u: Url) -> Option<Url> {
    u.set_fragment(None);

    // Strip tracking query parameters (utm_*, fbclid, gclid, etc.)
    let kept_pairs: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !kl.starts_with("utm_") && !TRACKING_PARAMS.contains(&kl.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if kept_pairs.is_empty() {
        u.set_query(None);
    } else {
        let mut ser = u.query_pairs_mut();
        ser.clear();
        for (k, v) in kept_pairs {
            ser.append_pair(&k, &v);
        }
    }

    // Strip trailing slash on non-root paths
    let path = u.path().to_string();
    if path.len() > 1 && path.ends_with('/') {
        u.set_path(path.trim_end_matches('/'));
    }

    Some(u)
}

pub fn dedupe_key(u: &Url) -> String {
    let host = u
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_start_matches("www.")
        .to_string();
    let path = u.path().trim_end_matches('/');
    match u.query() {
        Some(q) if !q.is_empty() => format!("{host}{path}?{q}"),
        _ => format!("{host}{path}"),
    }
}
