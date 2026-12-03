mod protocol;
mod service;
mod transport;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use service::SidecarService;
#[cfg(unix)]
use transport::run_unix_socket;
use transport::{generate_token, run_http, run_stdio, spawn_stdin_watchdog};

enum TransportMode {
    Stdio,
    Http(String),
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

struct CliConfig {
    mode: TransportMode,
    token: Option<String>,
    vault_path: Option<PathBuf>,
    default_app_id: Option<String>,
    passphrase_env: Option<String>,
    stdin_watchdog: bool,
}

fn parse_args() -> Result<Option<CliConfig>, String> {
    let mut mode = TransportMode::Stdio;
    let mut token = None;
    let mut vault_path = None;
    let mut default_app_id = None;
    let mut passphrase_env = None;
    let mut stdin_watchdog = true;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("stowd {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--stdio" => {
                mode = TransportMode::Stdio;
            }
            "--http" => {
                let addr = args
                    .next()
                    .ok_or_else(|| "--http requires an address (e.g. 127.0.0.1:0)".to_string())?;
                mode = TransportMode::Http(addr);
            }
            #[cfg(unix)]
            "--socket" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--socket requires a socket file path".to_string())?;
                mode = TransportMode::UnixSocket(PathBuf::from(path));
            }
            "--token" => {
                let t = args
                    .next()
                    .ok_or_else(|| "--token requires a bearer token value".to_string())?;
                token = Some(t);
            }
            "--vault" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--vault requires a vault.json path".to_string())?;
                vault_path = Some(PathBuf::from(p));
            }
            "--app" => {
                let app = args
                    .next()
                    .ok_or_else(|| "--app requires an app_id".to_string())?;
                default_app_id = Some(app);
            }
            "--passphrase-env" => {
                let var = args
                    .next()
                    .ok_or_else(|| "--passphrase-env requires an env var name".to_string())?;
                passphrase_env = Some(var);
            }
            "--no-stdin-watchdog" => {
                stdin_watchdog = false;
            }
            other => {
                return Err(format!("unknown argument: {other} (try --help)"));
            }
        }
    }

    Ok(Some(CliConfig {
        mode,
        token,
        vault_path,
        default_app_id,
        passphrase_env,
        stdin_watchdog,
    }))
}

fn print_help() {
    println!(
        "stowd {} — Persistent sidecar daemon for Stow\n\n\
USAGE:\n    \
stowd [OPTIONS]\n\n\
OPTIONS:\n    \
--stdio                  Run JSON-RPC 2.0 NDJSON over stdin/stdout (default)\n    \
--http <ADDR>            Run JSON-RPC 2.0 over HTTP (e.g. 127.0.0.1:0)\n    \
--socket <PATH>          Run JSON-RPC 2.0 over Unix domain socket (Unix only)\n    \
--token <SECRET>         Bearer token for --http/--socket (auto-generated if omitted)\n    \
--vault <PATH>           Override VaultProfile path (defaults to STOW_VAULT_PATH or ~/.config/stow/vault.json)\n    \
--app <APP_ID>           Default app_id when omitted from RPC params\n    \
--passphrase-env <VAR>   Read vault passphrase from env var and unlock on startup\n    \
--no-stdin-watchdog      Do not auto-exit --http/--socket mode when stdin closes\n    \
-V, --version            Print version\n    \
-h, --help               Print help",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("stowd: {msg}");
            return ExitCode::from(2);
        }
    };

    let service = Arc::new(SidecarService::new(cfg.vault_path, cfg.default_app_id));

    if let Some(env_var) = cfg.passphrase_env {
        match env::var(&env_var) {
            Ok(pass) => {
                if let Err(err) = service.unlock_at_startup(Some(&pass)) {
                    eprintln!("stowd: failed to unlock vault at startup: {}", err.message);
                    return ExitCode::from(1);
                }
            }
            Err(_) => {
                eprintln!("stowd: environment variable {env_var} is not set");
                return ExitCode::from(2);
            }
        }
    }

    let result = match cfg.mode {
        TransportMode::Stdio => run_stdio(service),
        TransportMode::Http(addr) => {
            if cfg.stdin_watchdog {
                spawn_stdin_watchdog(service.shutdown_flag());
            }
            let token = cfg.token.unwrap_or_else(generate_token);
            run_http(service, &addr, &token)
        }
        #[cfg(unix)]
        TransportMode::UnixSocket(path) => {
            if cfg.stdin_watchdog {
                spawn_stdin_watchdog(service.shutdown_flag());
            }
            let token = cfg.token.unwrap_or_else(generate_token);
            run_unix_socket(service, &path, &token)
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("stowd: {e}");
            ExitCode::from(1)
        }
    }
}
