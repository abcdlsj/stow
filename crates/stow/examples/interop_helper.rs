use std::env;
use std::path::Path;

use stow::profile::VaultProfile;
use stow::Stow;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: interop_helper <vault.json> <passphrase> <go_blob_hash>");
        std::process::exit(2);
    }
    let profile = VaultProfile::load_from(Path::new(&args[1])).expect("load vault profile");
    let pass = &args[2];
    let go_blob_hash = &args[3];

    let s = Stow::open_with_profile("interop", profile, Some(pass)).expect("unlock vault in rust");

    // Verify Go -> Rust decryption across KV, Docs, and Blobs.
    let greeting: Option<String> = s.kv().get("greeting").expect("rust kv get");
    assert_eq!(greeting.as_deref(), Some("from-go"));

    let doc = s
        .docs()
        .get("hello")
        .expect("rust doc get")
        .expect("doc exists");
    assert_eq!(doc.content_bytes().expect("doc bytes"), b"doc-from-go");

    let blob = s
        .blobs()
        .get(go_blob_hash)
        .expect("rust blob get")
        .expect("blob exists");
    assert_eq!(blob, b"blob-from-go");

    // Write Rust -> Go encrypted records.
    s.kv().set("reply", &"from-rust").expect("rust kv set");
    s.docs()
        .put("hello-rust", b"doc-from-rust", "text/plain")
        .expect("rust doc put");
    let rust_blob_hash = s.blobs().put(b"blob-from-rust").expect("rust blob put");
    println!("{rust_blob_hash}");
}
