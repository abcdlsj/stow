use std::env;
use std::path::Path;

use stow::{Vault, VaultProfile};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: interop_helper <vault.json> <passphrase> <go_blob_hash>");
        std::process::exit(2);
    }
    let profile = VaultProfile::load_from(Path::new(&args[1])).expect("load vault profile");
    let pass = &args[2];
    let go_blob_hash = &args[3];

    let vault = Vault::builder()
        .profile(profile)
        .passphrase(pass)
        .open()
        .expect("unlock vault in rust");
    let scope = vault.scope("interop");

    // Verify Go -> Rust decryption across collections (kv, docs) and blobs.
    let kv = scope.collection::<String>("kv").lww();
    let greeting = kv.get("greeting").expect("rust kv get").map(|e| e.value);
    assert_eq!(greeting.as_deref(), Some("from-go"));

    let docs = scope.collection::<String>("docs").keep_both();
    let doc = docs
        .get("hello")
        .expect("rust doc get")
        .expect("doc exists");
    assert_eq!(doc.value, "doc-from-go");

    let blob = scope
        .blobs()
        .get(go_blob_hash)
        .expect("rust blob get")
        .expect("blob exists");
    assert_eq!(blob, b"blob-from-go");

    // Write Rust -> Go encrypted records.
    kv.put("reply", &"from-rust".to_string())
        .send()
        .expect("rust kv put");
    docs.put("hello-rust", &"doc-from-rust".to_string())
        .send()
        .expect("rust doc put");
    let rust_blob_hash = scope.blobs().put(b"blob-from-rust").expect("rust blob put");
    println!("{rust_blob_hash}");
}
