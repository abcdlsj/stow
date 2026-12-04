use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};

fn stowd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_stowd")
}

fn rpc_stdio(
    stdin: &mut impl Write,
    reader: &mut BufReader<impl Read>,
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
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

fn http_rpc(addr: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp_body.to_string())
}

#[test]
fn stdio_v2_end_to_end_collections_nested_scopes_and_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.json");
    let data_root = dir.path().join("data");

    let mut child = Command::new(stowd_bin())
        .args(["--stdio", "--vault", vault_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. Ping reports protocol_version == 2.
    let pong = rpc_stdio(&mut stdin, &mut stdout, 1, "ping", json!({}));
    assert_eq!(pong["result"]["pong"], true);
    assert_eq!(pong["result"]["protocol_version"], 2);

    // 2. Legacy v0.1 methods are removed cleanly.
    let legacy = rpc_stdio(
        &mut stdin,
        &mut stdout,
        2,
        "kv.get",
        json!({"app_id": "zoet", "key": "x"}),
    );
    assert_eq!(legacy["error"]["code"], -32601);

    // 3. Onboard encrypted local vault.
    let ob = rpc_stdio(
        &mut stdin,
        &mut stdout,
        3,
        "onboard.local",
        json!({
            "root": data_root.to_str().unwrap(),
            "passphrase": "sidecar-v2-password"
        }),
    );
    assert_eq!(ob["result"]["unlocked"], true);
    assert_eq!(ob["result"]["profile"]["encrypted"], true);

    // 4. Nested scope collection put / get / list / conflict.
    let put1 = rpc_stdio(
        &mut stdin,
        &mut stdout,
        4,
        "collection.put",
        json!({
            "scope": ["zoet", "playlists"],
            "collection": "items",
            "key": "chill",
            "value": {"tracks": ["a.mp3"]},
            "policy": "keep_both",
            "if_rev": 0
        }),
    );
    assert_eq!(put1["result"]["outcome"], "saved");
    assert_eq!(put1["result"]["entry"]["rev"], 1);

    let put2 = rpc_stdio(
        &mut stdin,
        &mut stdout,
        5,
        "collection.put",
        json!({
            "scope": "zoet/playlists",
            "collection": "items",
            "key": "chill",
            "value": {"tracks": ["a.mp3", "b.mp3"]},
            "policy": "keep_both",
            "if_rev": 1
        }),
    );
    assert_eq!(put2["result"]["entry"]["rev"], 2);

    let conflict = rpc_stdio(
        &mut stdin,
        &mut stdout,
        6,
        "collection.put",
        json!({
            "scope": "zoet/playlists",
            "collection": "items",
            "key": "chill",
            "value": {"tracks": ["stale.mp3"]},
            "policy": "keep_both",
            "if_rev": 1
        }),
    );
    assert_eq!(conflict["result"]["outcome"], "conflict");
    assert!(conflict["result"]["conflict_entry"]["key"]
        .as_str()
        .unwrap()
        .starts_with("chill.conflict."));

    // 5. Collection sync with incremental cursor skip.
    let s1 = rpc_stdio(
        &mut stdin,
        &mut stdout,
        7,
        "collection.sync",
        json!({
            "scope": "zoet/playlists",
            "collection": "items",
            "policy": "lww",
            "local": {}
        }),
    );
    assert_eq!(s1["result"]["report"]["pulled"], 2);
    let merged = s1["result"]["merged"].clone();
    let cursor = s1["result"]["cursor"].as_str().unwrap().to_string();

    let s2 = rpc_stdio(
        &mut stdin,
        &mut stdout,
        8,
        "collection.sync",
        json!({
            "scope": "zoet/playlists",
            "collection": "items",
            "policy": "lww",
            "local": merged,
            "cursor": cursor
        }),
    );
    assert_eq!(s2["result"]["report"]["skipped"], 2);
    assert_eq!(s2["result"]["report"]["pulled"], 0);
    assert_eq!(s2["result"]["report"]["pushed"], 0);

    // 6. Blobs put / exists / get / list / delete.
    let b_put = rpc_stdio(
        &mut stdin,
        &mut stdout,
        9,
        "blobs.put",
        json!({
            "scope": "zoet",
            "data_b64": B64.encode(b"v2-blob-payload")
        }),
    );
    let hash = b_put["result"]["hash"].as_str().unwrap().to_string();

    let b_list = rpc_stdio(
        &mut stdin,
        &mut stdout,
        10,
        "blobs.list",
        json!({"scope": "zoet"}),
    );
    assert_eq!(b_list["result"]["hashes"], json!([hash]));

    let b_get = rpc_stdio(
        &mut stdin,
        &mut stdout,
        11,
        "blobs.get",
        json!({"scope": "zoet", "hash": hash}),
    );
    assert_eq!(b_get["result"]["found"], true);
    assert_eq!(
        B64.decode(b_get["result"]["data_b64"].as_str().unwrap())
            .unwrap(),
        b"v2-blob-payload"
    );

    let _ = rpc_stdio(&mut stdin, &mut stdout, 12, "shutdown", json!({}));
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn http_transport_auth_and_concurrent_requests() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("vault.json");
    let data_root = dir.path().join("data");

    let mut child = Command::new(stowd_bin())
        .args([
            "--http",
            "127.0.0.1:0",
            "--no-stdin-watchdog",
            "--vault",
            vault_path.to_str().unwrap(),
            "--app",
            "beck",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ready_line = String::new();
    stdout.read_line(&mut ready_line).unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["protocol_version"], 2);
    let addr = ready["addr"].as_str().unwrap().to_string();
    let token = ready["token"].as_str().unwrap().to_string();

    // Missing Bearer token -> 401.
    let (st_unauth, _) = http_rpc(&addr, None, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    assert_eq!(st_unauth, 401);

    // Onboard.
    let ob_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "onboard.local",
        "params": {"root": data_root.to_str().unwrap()}
    })
    .to_string();
    let (st_ob, _) = http_rpc(&addr, Some(&token), &ob_body);
    assert_eq!(st_ob, 200);

    // Fire 8 concurrent HTTP writes across threads.
    let mut handles = Vec::new();
    for i in 0..8usize {
        let a = addr.clone();
        let t = token.clone();
        handles.push(thread::spawn(move || {
            let body = json!({
                "jsonrpc": "2.0",
                "id": 100 + i,
                "method": "collection.put",
                "params": {
                    "collection": "settings",
                    "key": format!("k{i}"),
                    "value": i
                }
            })
            .to_string();
            let (st, resp) = http_rpc(&a, Some(&t), &body);
            assert_eq!(st, 200, "resp: {resp}");
            let v: Value = serde_json::from_str(&resp).unwrap();
            assert_eq!(v["result"]["outcome"], "saved");
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let list_body = json!({
        "jsonrpc": "2.0",
        "id": 200,
        "method": "collection.list",
        "params": {"collection": "settings"}
    })
    .to_string();
    let (st_list, resp_list) = http_rpc(&addr, Some(&token), &list_body);
    assert_eq!(st_list, 200);
    let parsed: Value = serde_json::from_str(&resp_list).unwrap();
    assert_eq!(parsed["result"]["entries"].as_array().unwrap().len(), 8);

    let _ = http_rpc(
        &addr,
        Some(&token),
        r#"{"jsonrpc":"2.0","id":999,"method":"shutdown"}"#,
    );
    let status = child.wait().unwrap();
    assert!(status.success());
}
