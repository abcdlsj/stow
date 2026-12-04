use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rand::RngCore;
use serde_json::json;

use crate::service::SidecarService;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const ACCEPT_POLL_MS: u64 = 25;

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Watches stdin for EOF so HTTP/Unix sidecar processes exit cleanly when the
/// parent app terminates or crashes.
pub fn spawn_stdin_watchdog(shutdown: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 256];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    shutdown.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(_) => {}
            }
        }
    });
}

pub fn run_stdio(service: Arc<SidecarService>) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut line = String::new();

    loop {
        if service.is_shutdown() {
            break;
        }
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = service.handle_raw(trimmed);
        let serialized = serde_json::to_string(&resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writer.write_all(serialized.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

pub fn run_http(service: Arc<SidecarService>, bind_addr: &str, token: &str) -> io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    emit_ready(json!({
        "ready": true,
        "protocol_version": crate::service::PROTOCOL_VERSION,
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "transport": "http",
        "addr": local_addr.to_string(),
        "token": token,
    }))?;

    let token = Arc::new(token.to_string());
    while !service.is_shutdown() {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let svc = Arc::clone(&service);
                let tok = Arc::clone(&token);
                thread::spawn(move || {
                    let _ = handle_http_stream(stream, &svc, &tok);
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn run_unix_socket(
    service: Arc<SidecarService>,
    socket_path: &Path,
    token: &str,
) -> io::Result<()> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;

    emit_ready(json!({
        "ready": true,
        "protocol_version": crate::service::PROTOCOL_VERSION,
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "transport": "unix",
        "socket": socket_path.display().to_string(),
        "token": token,
    }))?;

    let token = Arc::new(token.to_string());
    while !service.is_shutdown() {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let svc = Arc::clone(&service);
                let tok = Arc::clone(&token);
                thread::spawn(move || {
                    let _ = handle_http_stream(stream, &svc, &tok);
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
            Err(e) => {
                let _ = std::fs::remove_file(socket_path);
                return Err(e);
            }
        }
    }
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn emit_ready(payload: serde_json::Value) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = stdout.lock();
    let line = serde_json::to_string(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    w.write_all(line.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush()
}

pub fn handle_http_stream<S: Read + Write>(
    mut stream: S,
    service: &SidecarService,
    expected_token: &str,
) -> io::Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line)?;
    if n == 0 {
        return Ok(());
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut total_header_bytes = n;
    let mut content_length: usize = 0;
    let mut auth_header: Option<String> = None;

    loop {
        let mut hline = String::new();
        let hn = reader.read_line(&mut hline)?;
        if hn == 0 {
            break;
        }
        total_header_bytes += hn;
        if total_header_bytes > MAX_HEADER_BYTES {
            return write_http_json(
                reader.into_inner(),
                431,
                "Request Header Fields Too Large",
                r#"{"error":"headers too large"}"#,
            );
        }
        let trimmed = hline.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "content-length" {
                content_length = v_trim.parse().unwrap_or(0);
            } else if k_lower == "authorization" {
                auth_header = Some(v_trim.to_string());
            }
        }
    }

    if method == "GET" && path == "/healthz" {
        let body = json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
        })
        .to_string();
        return write_http_json(reader.into_inner(), 200, "OK", &body);
    }

    if path != "/rpc" {
        return write_http_json(
            reader.into_inner(),
            404,
            "Not Found",
            r#"{"error":"not found"}"#,
        );
    }
    if method != "POST" {
        return write_http_json(
            reader.into_inner(),
            405,
            "Method Not Allowed",
            r#"{"error":"method not allowed"}"#,
        );
    }

    if !is_authorized(auth_header.as_deref(), expected_token) {
        return write_http_json(
            reader.into_inner(),
            401,
            "Unauthorized",
            r#"{"error":"unauthorized"}"#,
        );
    }

    if content_length > MAX_BODY_BYTES {
        return write_http_json(
            reader.into_inner(),
            413,
            "Payload Too Large",
            r#"{"error":"payload too large"}"#,
        );
    }

    let mut body_bytes = vec![0u8; content_length];
    reader.read_exact(&mut body_bytes)?;
    let body_str = match std::str::from_utf8(&body_bytes) {
        Ok(s) => s,
        Err(_) => {
            return write_http_json(
                reader.into_inner(),
                400,
                "Bad Request",
                r#"{"error":"invalid utf-8 body"}"#,
            );
        }
    };

    let resp = service.handle_raw(body_str);
    let resp_json =
        serde_json::to_string(&resp).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_http_json(reader.into_inner(), 200, "OK", &resp_json)
}

fn is_authorized(header: Option<&str>, expected_token: &str) -> bool {
    let Some(h) = header else {
        return false;
    };
    let Some(token) = h.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(token.as_bytes(), expected_token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_http_json<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &str,
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    writer.write_all(body.as_bytes())?;
    writer.flush()
}
