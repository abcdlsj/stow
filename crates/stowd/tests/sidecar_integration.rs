use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};
use tempfile::TempDir;

fn stowd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_stowd")
}

fn send_stdio_rpc(
    stdin: &mut impl Write,
    stdout: &mut BufReader<impl Read>,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    writeln!(stdin, "{req}").expect("write rpc request");
    stdin.flush().expect("flush stdin");

    let mut line = String::new();
    let n = stdout.read_line(&mut line).expect("read rpc response");
    assert!(n > 0, "unexpected EOF from stowd");
    serde_json::from_str(&line).expect("valid json rpc response")
}

fn send_http_raw<S: Read + Write>(
    stream: &mut S,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).expect("write http req");
    stream.flush().expect("flush http req");

    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read http resp");
    let (head, body) = resp.split_once("\r\n\r\n").expect("http response framing");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, body.to_string())
}

#[test]
fn stdio_sidecar_full_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let vault_path = tmp.path().join("vault.json");
    let data_dir = tmp.path().join("vault-data");

    let mut child = Command::new(stowd_bin())
        .args([
            "--stdio",
            "--vault",
            vault_path.to_str().unwrap(),
            "--app",
            "zoet",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn stowd");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. Ping & unconfigured discover
    let pong = send_stdio_rpc(&mut stdin, &mut stdout, 1, "ping", json!({}));
    assert_eq!(pong["result"]["pong"], true);

    let disc = send_stdio_rpc(&mut stdin, &mut stdout, 2, "vault.discover", json!({}));
    assert_eq!(disc["result"]["configured"], false);

    // 2. Local encrypted onboarding + auto unlock
    let onboard = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        3,
        "onboard.local",
        json!({
            "root": data_dir.to_str().unwrap(),
            "passphrase": "sidecar-secret-passphrase",
        }),
    );
    assert_eq!(onboard["result"]["unlocked"], true);
    assert_eq!(onboard["result"]["profile"]["encrypted"], true);
    assert!(vault_path.is_file());

    // 3. KV set/get/list/delete using default app_id ("zoet") and isolated second app ("beck")
    let set_resp = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        4,
        "kv.set",
        json!({ "key": "playback.volume", "value": 0.75 }),
    );
    assert_eq!(set_resp["result"]["key"], "playback.volume");

    let get_resp = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        5,
        "kv.get",
        json!({ "key": "playback.volume" }),
    );
    assert_eq!(get_resp["result"]["found"], true);
    assert_eq!(get_resp["result"]["value"], 0.75);

    // Namespace isolation check
    let other_app = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        6,
        "kv.get",
        json!({ "app_id": "beck", "key": "playback.volume" }),
    );
    assert_eq!(other_app["result"]["found"], false);

    // 4. Docs put/get/put_checked/list/delete
    let doc_put = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        7,
        "docs.put",
        json!({
            "id": "notes/welcome",
            "content_utf8": "# Hello from stowd",
            "content_type": "text/markdown",
        }),
    );
    assert_eq!(doc_put["result"]["rev"], 1);

    let doc_checked = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        8,
        "docs.put_checked",
        json!({
            "id": "notes/welcome",
            "base_rev": 1,
            "content_utf8": "# Updated",
            "content_type": "text/markdown",
        }),
    );
    assert_eq!(doc_checked["result"]["outcome"], "saved");
    assert_eq!(doc_checked["result"]["doc"]["rev"], 2);

    let doc_list = send_stdio_rpc(&mut stdin, &mut stdout, 9, "docs.list", json!({}));
    assert_eq!(doc_list["result"]["ids"], json!(["notes/welcome"]));

    // 5. Blobs put/exists/get/delete
    let raw_bytes = b"\x89PNG\r\n\x1a\ncover-data";
    let blob_put = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        10,
        "blobs.put",
        json!({ "data_b64": B64.encode(raw_bytes) }),
    );
    let hash = blob_put["result"]["hash"].as_str().unwrap().to_string();
    assert_eq!(hash.len(), 64);

    let blob_exists = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        11,
        "blobs.exists",
        json!({ "hash": hash }),
    );
    assert_eq!(blob_exists["result"]["exists"], true);

    let blob_get = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        12,
        "blobs.get",
        json!({ "hash": hash }),
    );
    assert_eq!(blob_get["result"]["found"], true);
    assert_eq!(
        B64.decode(blob_get["result"]["data_b64"].as_str().unwrap())
            .unwrap(),
        raw_bytes
    );

    // 6. Lock -> verify VAULT_LOCKED, wrong passphrase -> INVALID_KEY, right passphrase -> ok
    let lock_resp = send_stdio_rpc(&mut stdin, &mut stdout, 13, "vault.lock", json!({}));
    assert_eq!(lock_resp["result"]["locked"], true);

    let locked_err = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        14,
        "kv.get",
        json!({ "key": "playback.volume" }),
    );
    assert_eq!(locked_err["error"]["code"], -32002);
    assert_eq!(locked_err["error"]["data"]["code_name"], "VAULT_LOCKED");

    let bad_key = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        15,
        "vault.open",
        json!({ "passphrase": "wrong-password" }),
    );
    assert_eq!(bad_key["error"]["code"], -32003);
    assert_eq!(bad_key["error"]["data"]["code_name"], "INVALID_KEY");

    let good_key = send_stdio_rpc(
        &mut stdin,
        &mut stdout,
        16,
        "vault.open",
        json!({ "passphrase": "sidecar-secret-passphrase" }),
    );
    assert_eq!(good_key["result"]["unlocked"], true);

    // 7. Shutdown cleanly
    let shut = send_stdio_rpc(&mut stdin, &mut stdout, 17, "shutdown", json!({}));
    assert_eq!(shut["result"]["shutting_down"], true);

    drop(stdin);
    let status = child.wait().expect("wait stowd");
    assert!(status.success());
}

#[test]
fn http_sidecar_auth_and_stdin_watchdog() {
    let tmp = TempDir::new().unwrap();
    let vault_path = tmp.path().join("vault.json");
    let data_dir = tmp.path().join("vault-data");

    let mut child = Command::new(stowd_bin())
        .args([
            "--http",
            "127.0.0.1:0",
            "--vault",
            vault_path.to_str().unwrap(),
            "--app",
            "quiet",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn stowd http");

    let stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut ready_line = String::new();
    stdout.read_line(&mut ready_line).expect("read ready line");
    let ready: Value = serde_json::from_str(&ready_line).expect("parse ready json");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["transport"], "http");
    let addr = ready["addr"].as_str().unwrap();
    let token = ready["token"].as_str().unwrap();
    assert_eq!(token.len(), 64);

    // Healthz requires no token
    let mut s = TcpStream::connect(addr).unwrap();
    let (code, body) = send_http_raw(&mut s, "GET", "/healthz", None, "");
    assert_eq!(code, 200);
    assert!(body.contains(r#""ok":true"#));

    // Missing / wrong token rejected with 401
    let ping_req = json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}).to_string();
    let mut s = TcpStream::connect(addr).unwrap();
    let (code, _) = send_http_raw(&mut s, "POST", "/rpc", None, &ping_req);
    assert_eq!(code, 401);

    let mut s = TcpStream::connect(addr).unwrap();
    let (code, _) = send_http_raw(&mut s, "POST", "/rpc", Some("bad-token"), &ping_req);
    assert_eq!(code, 401);

    // Valid token works for onboard + KV roundtrip
    let onboard_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "onboard.local",
        "params": { "root": data_dir.to_str().unwrap() }
    })
    .to_string();
    let mut s = TcpStream::connect(addr).unwrap();
    let (code, body) = send_http_raw(&mut s, "POST", "/rpc", Some(token), &onboard_req);
    assert_eq!(code, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["unlocked"], true);

    let set_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "kv.set",
        "params": { "key": "theme", "value": "dark" }
    })
    .to_string();
    let mut s = TcpStream::connect(addr).unwrap();
    let (code, _) = send_http_raw(&mut s, "POST", "/rpc", Some(token), &set_req);
    assert_eq!(code, 200);

    // Dropping stdin triggers stdin watchdog and exits stowd automatically.
    drop(stdin);
    let status = child.wait().expect("wait stowd exit via watchdog");
    assert!(status.success());
}

#[cfg(unix)]
#[test]
fn unix_socket_sidecar_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("stowd.sock");
    let vault_path = tmp.path().join("vault.json");

    let mut child = Command::new(stowd_bin())
        .args([
            "--socket",
            sock_path.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn stowd unix");

    let _stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut ready_line = String::new();
    stdout.read_line(&mut ready_line).expect("read ready line");
    let ready: Value = serde_json::from_str(&ready_line).expect("parse ready json");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["transport"], "unix");
    let token = ready["token"].as_str().unwrap();

    let ping_req = json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}).to_string();
    let mut stream = UnixStream::connect(&sock_path).unwrap();
    let (code, body) = send_http_raw(&mut stream, "POST", "/rpc", Some(token), &ping_req);
    assert_eq!(code, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["pong"], true);

    // Shutdown cleanly and verify socket file is removed
    let shut_req = json!({"jsonrpc":"2.0","id":2,"method":"shutdown","params":{}}).to_string();
    let mut stream = UnixStream::connect(&sock_path).unwrap();
    let (code, _) = send_http_raw(&mut stream, "POST", "/rpc", Some(token), &shut_req);
    assert_eq!(code, 200);

    let status = child.wait().expect("wait stowd unix");
    assert!(status.success());
    assert!(!sock_path.exists(), "socket file should be cleaned up");
}
