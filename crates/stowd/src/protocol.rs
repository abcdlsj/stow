use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stow::error::Error as StowError;

pub const JSONRPC_VERSION: &str = "2.0";

// Standard JSON-RPC 2.0 error codes.
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;

// Stow domain error codes.
pub const ERR_VAULT_NOT_CONFIGURED: i32 = -32001;
pub const ERR_VAULT_LOCKED: i32 = -32002;
pub const ERR_INVALID_KEY: i32 = -32003;
pub const ERR_NOT_FOUND: i32 = -32004;
pub const ERR_PRECONDITION_FAILED: i32 = -32005;
pub const ERR_INVALID_ARGUMENT: i32 = -32006;
pub const ERR_TRANSPORT: i32 = -32007;
pub const ERR_CRYPTO: i32 = -32008;

#[derive(Debug, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct RpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Debug, Serialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }
}

impl RpcError {
    pub fn new(code: i32, code_name: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(json!({ "code_name": code_name })),
        }
    }

    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self::new(ERR_PARSE, "PARSE_ERROR", msg)
    }

    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_REQUEST, "INVALID_REQUEST", msg)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            ERR_METHOD_NOT_FOUND,
            "METHOD_NOT_FOUND",
            format!("unknown method: {method}"),
        )
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_PARAMS, "INVALID_PARAMS", msg)
    }

    pub fn vault_locked() -> Self {
        Self::new(
            ERR_VAULT_LOCKED,
            "VAULT_LOCKED",
            "vault is not unlocked; call vault.open first",
        )
    }

    pub fn from_stow(err: StowError) -> Self {
        match err {
            StowError::VaultNotConfigured(p) => Self::new(
                ERR_VAULT_NOT_CONFIGURED,
                "VAULT_NOT_CONFIGURED",
                format!("no stow vault configured (expected at {p})"),
            ),
            StowError::KeyRequired => Self::new(
                ERR_VAULT_LOCKED,
                "KEY_REQUIRED",
                "encryption key required for encrypted vault",
            ),
            StowError::InvalidKey => Self::new(
                ERR_INVALID_KEY,
                "INVALID_KEY",
                "invalid passphrase or recovery key",
            ),
            StowError::NotFound(p) => {
                Self::new(ERR_NOT_FOUND, "NOT_FOUND", format!("object not found: {p}"))
            }
            StowError::PreconditionFailed(p) => Self::new(
                ERR_PRECONDITION_FAILED,
                "PRECONDITION_FAILED",
                format!("precondition failed (concurrent write) on {p}"),
            ),
            StowError::InvalidScope(id) => Self::new(
                ERR_INVALID_ARGUMENT,
                "INVALID_SCOPE",
                format!("invalid scope or collection name: {id}"),
            ),
            StowError::InvalidArgument(msg) => {
                Self::new(ERR_INVALID_ARGUMENT, "INVALID_ARGUMENT", msg)
            }
            StowError::Crypto(msg) => Self::new(ERR_CRYPTO, "CRYPTO_ERROR", msg),
            StowError::Http { status, message } => Self {
                code: ERR_TRANSPORT,
                message: format!("http error ({status}): {message}"),
                data: Some(json!({ "code_name": "HTTP_ERROR", "status": status })),
            },
            StowError::Transport(msg) => Self::new(ERR_TRANSPORT, "TRANSPORT_ERROR", msg),
            StowError::Serde(e) => Self::new(ERR_INTERNAL, "SERDE_ERROR", e.to_string()),
            StowError::Io(e) => Self::new(ERR_INTERNAL, "IO_ERROR", e.to_string()),
        }
    }
}
