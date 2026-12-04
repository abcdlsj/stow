//! Interoperability helper invoked by `go test` (`TestRustGoCrossLanguageInterop`)
//! to verify that Rust and Go SDKs read and write the exact same encrypted `STOW1`
//! v0.2 Vault format (`Vault` -> `Scope` -> `Collection` / `Blobs`).

use std::env;
use std::path::PathBuf;

use serde_json::json;
use stow::Vault;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: interop_helper <write|verify> <profile_path> <passphrase>");
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let profile_path = PathBuf::from(&args[2]);
    let passphrase = args[3].as_str();

    let vault = Vault::builder()
        .profile_path(&profile_path)
        .passphrase(passphrase)
        .open()
        .expect("rust open vault");

    let zoet = vault.scope("zoet");
    let settings = zoet.collection::<serde_json::Value>("settings").lww();
    let notes = zoet
        .scope("workspace")
        .collection::<String>("notes")
        .keep_both();
    let blobs = zoet.blobs();

    match mode {
        "write" => {
            settings
                .put("rust_key", &json!({"from": "rust", "n": 42}))
                .send()
                .expect("rust collection put");
            notes
                .put("hello", &"hello from rust v0.2".to_string())
                .send()
                .expect("rust nested scope put");
            let hash = blobs.put(b"binary-from-rust-v0.2").expect("rust blob put");
            println!("RUST_BLOB_HASH={hash}");
        }
        "verify" => {
            let go_kv = settings
                .get("go_key")
                .expect("rust get go_key")
                .expect("go_key present");
            assert_eq!(go_kv.value, json!({"from": "go", "ok": true}));

            let go_note = notes
                .get("go-note")
                .expect("rust get go-note")
                .expect("go-note present");
            assert_eq!(go_note.value, "hello from go v0.2");

            let expected_hash = args.get(4).expect("expected go blob hash arg");
            let blob = blobs
                .get(expected_hash)
                .expect("rust get go blob")
                .expect("go blob present");
            assert_eq!(blob, b"binary-from-go-v0.2");
            println!("RUST_VERIFY_OK");
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
