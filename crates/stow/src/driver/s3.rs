use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::driver::local::hex_lower;
use crate::driver::{ObjectMeta, PutCondition, StorageDriver, StoredObject};
use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub prefix: String,
    pub path_style: bool,
}

pub struct S3Driver {
    cfg: S3Config,
    agent: ureq::Agent,
}

impl S3Driver {
    pub fn new(cfg: S3Config) -> Result<Self> {
        if cfg.endpoint.trim().is_empty() || cfg.bucket.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "s3 endpoint and bucket must not be empty".into(),
            ));
        }
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self { cfg, agent })
    }

    fn full_key(&self, path: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        let k = path.trim_start_matches('/');
        if p.is_empty() {
            k.to_string()
        } else {
            format!("{p}/{k}")
        }
    }

    fn strip_prefix(&self, key: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        if p.is_empty() {
            key.to_string()
        } else {
            key.strip_prefix(&format!("{p}/"))
                .unwrap_or(key)
                .to_string()
        }
    }

    fn build_url_and_canonical(
        &self,
        key: Option<&str>,
        query: &[(&str, &str)],
    ) -> Result<(String, String, String, String)> {
        let endpoint = self.cfg.endpoint.trim_end_matches('/');
        let (scheme, host_and_base) = endpoint
            .split_once("://")
            .ok_or_else(|| Error::InvalidArgument(format!("invalid endpoint URL: {endpoint}")))?;
        let (base_host, base_path) = match host_and_base.split_once('/') {
            Some((h, p)) => (h, format!("/{}", p.trim_matches('/'))),
            None => (host_and_base, String::new()),
        };

        let (host, canonical_uri) = if self.cfg.path_style {
            let uri = match key {
                Some(k) if !k.is_empty() => format!(
                    "{}/{}/{}",
                    base_path,
                    uri_encode_seg(&self.cfg.bucket),
                    uri_encode_path(k)
                ),
                _ => format!("{}/{}", base_path, uri_encode_seg(&self.cfg.bucket)),
            };
            (base_host.to_string(), uri)
        } else {
            let host = format!("{}.{}", self.cfg.bucket, base_host);
            let uri = match key {
                Some(k) if !k.is_empty() => format!("{}/{}", base_path, uri_encode_path(k)),
                _ => {
                    if base_path.is_empty() {
                        "/".to_string()
                    } else {
                        base_path
                    }
                }
            };
            (host, uri)
        };

        let mut sorted_q: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| (uri_encode_seg(k), uri_encode_seg(v)))
            .collect();
        sorted_q.sort();
        let canonical_query = sorted_q
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");

        let url = if canonical_query.is_empty() {
            format!("{scheme}://{host}{canonical_uri}")
        } else {
            format!("{scheme}://{host}{canonical_uri}?{canonical_query}")
        };
        Ok((url, host, canonical_uri, canonical_query))
    }

    fn sign_headers(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Vec<(String, String)> {
        let (amz_date, date_stamp) = utc_now_amz();
        let payload_hash = sha256_hex(payload);

        let mut headers: Vec<(String, String)> = vec![
            ("host".to_string(), host.to_string()),
            ("x-amz-content-sha256".to_string(), payload_hash.clone()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ];
        for (k, v) in extra_headers {
            headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
        }
        headers.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers = headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let region = if self.cfg.region.trim().is_empty() {
            "auto"
        } else {
            self.cfg.region.as_str()
        };
        let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.cfg.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.cfg.access_key_id, credential_scope, signed_headers, signature
        );

        let mut out = vec![
            ("x-amz-content-sha256".to_string(), payload_hash),
            ("x-amz-date".to_string(), amz_date),
            ("authorization".to_string(), authorization),
        ];
        for (k, v) in extra_headers {
            out.push(((*k).to_string(), (*v).to_string()));
        }
        out
    }
}

impl StorageDriver for S3Driver {
    fn get(&self, path: &str) -> Result<Option<StoredObject>> {
        let key = self.full_key(path);
        let (url, host, uri, query) = self.build_url_and_canonical(Some(&key), &[])?;
        let headers = self.sign_headers("GET", &host, &uri, &query, &[], &[]);

        let mut req = self.agent.get(&url);
        for (k, v) in headers {
            req = req.header(&k, &v);
        }
        let mut resp = req.call().map_err(|e| Error::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(Error::Http {
                status,
                message: body,
            });
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        let data = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| Error::Transport(e.to_string()))?;
        Ok(Some(StoredObject {
            data,
            version: etag,
        }))
    }

    fn head(&self, path: &str) -> Result<Option<String>> {
        let key = self.full_key(path);
        let (url, host, uri, query) = self.build_url_and_canonical(Some(&key), &[])?;
        let headers = self.sign_headers("HEAD", &host, &uri, &query, &[], &[]);

        let mut req = self.agent.head(&url);
        for (k, v) in headers {
            req = req.header(&k, &v);
        }
        let mut resp = req.call().map_err(|e| Error::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(Error::Http {
                status,
                message: body,
            });
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        Ok(Some(etag))
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        let key = self.full_key(path);
        let (url, host, uri, query) = self.build_url_and_canonical(Some(&key), &[])?;

        let mut extra: Vec<(&str, &str)> = vec![("content-type", "application/octet-stream")];
        let quoted;
        match cond {
            PutCondition::Always => {}
            PutCondition::IfAbsent => extra.push(("if-none-match", "*")),
            PutCondition::IfMatch(v) => {
                quoted = format!("\"{}\"", v.trim_matches('"'));
                extra.push(("if-match", &quoted));
            }
        }
        let headers = self.sign_headers("PUT", &host, &uri, &query, data, &extra);

        let mut req = self.agent.put(&url);
        for (k, v) in headers {
            req = req.header(&k, &v);
        }
        let mut resp = req
            .send(data)
            .map_err(|e| Error::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 412 || status == 409 {
            return Err(Error::PreconditionFailed(path.to_string()));
        }
        if !(200..300).contains(&status) {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(Error::Http {
                status,
                message: body,
            });
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        Ok(etag)
    }

    fn delete(&self, path: &str) -> Result<()> {
        let key = self.full_key(path);
        let (url, host, uri, query) = self.build_url_and_canonical(Some(&key), &[])?;
        let headers = self.sign_headers("DELETE", &host, &uri, &query, &[], &[]);

        let mut req = self.agent.delete(&url);
        for (k, v) in headers {
            req = req.header(&k, &v);
        }
        let mut resp = req.call().map_err(|e| Error::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        Err(Error::Http {
            status,
            message: body,
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .list_meta(prefix)?
            .into_iter()
            .map(|m| m.path)
            .collect())
    }

    fn list_meta(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let full_prefix = self.full_key(prefix);
        let mut results = Vec::new();
        let mut continuation: Option<String> = None;

        loop {
            let mut q: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", &full_prefix)];
            if let Some(tok) = continuation.as_deref() {
                q.push(("continuation-token", tok));
            }
            let (url, host, uri, query) = self.build_url_and_canonical(None, &q)?;
            let headers = self.sign_headers("GET", &host, &uri, &query, &[], &[]);

            let mut req = self.agent.get(&url);
            for (k, v) in headers {
                req = req.header(&k, &v);
            }
            let mut resp = req.call().map_err(|e| Error::Transport(e.to_string()))?;
            let status = resp.status().as_u16();
            let body = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| Error::Transport(e.to_string()))?;
            if !(200..300).contains(&status) {
                return Err(Error::Http {
                    status,
                    message: body,
                });
            }

            for block in extract_xml_tags(&body, "Contents") {
                if let Some(key) = extract_xml_tags(&block, "Key").into_iter().next() {
                    let version = extract_xml_tags(&block, "ETag")
                        .into_iter()
                        .next()
                        .map(|e| xml_unescape(&e).trim_matches('"').to_string())
                        .filter(|e| !e.is_empty());
                    results.push(ObjectMeta {
                        path: self.strip_prefix(&xml_unescape(&key)),
                        version,
                    });
                }
            }
            let truncated = extract_xml_tags(&body, "IsTruncated")
                .first()
                .map(|s| s == "true")
                .unwrap_or(false);
            if truncated {
                continuation = extract_xml_tags(&body, "NextContinuationToken")
                    .into_iter()
                    .next()
                    .map(|s| xml_unescape(&s));
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        results.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(results)
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn uri_encode_seg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(uri_encode_seg)
        .collect::<Vec<_>>()
        .join("/")
}

fn extract_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            break;
        };
        out.push(after[..end].to_string());
        rest = &after[end + close.len()..];
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Formats current UTC timestamp as `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` without external chrono crates.
fn utc_now_amz() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (Gregorian UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date = format!("{year:04}{m:02}{d:02}");
    let full = format!("{date}T{hour:02}{min:02}{sec:02}Z");
    (full, date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_list_extraction_and_sigv4_headers_work() {
        let sample = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>apps/zoet/kv/a.json</Key></Contents><Contents><Key>apps/zoet/kv/b.json</Key></Contents></ListBucketResult>";
        let keys = extract_xml_tags(sample, "Key");
        assert_eq!(keys, vec!["apps/zoet/kv/a.json", "apps/zoet/kv/b.json"]);

        let drv = S3Driver::new(S3Config {
            endpoint: "https://acct.r2.cloudflarestorage.com".into(),
            region: "auto".into(),
            bucket: "stow-vault".into(),
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET_TEST".into(),
            prefix: String::new(),
            path_style: true,
        })
        .unwrap();
        let (url, host, uri, query) = drv
            .build_url_and_canonical(Some("apps/zoet/kv/vol.json"), &[])
            .unwrap();
        assert_eq!(
            url,
            "https://acct.r2.cloudflarestorage.com/stow-vault/apps/zoet/kv/vol.json"
        );
        let hdrs = drv.sign_headers("PUT", &host, &uri, &query, b"hello", &[]);
        assert!(hdrs
            .iter()
            .any(|(k, v)| k == "authorization" && v.starts_with("AWS4-HMAC-SHA256 ")));
    }
}
