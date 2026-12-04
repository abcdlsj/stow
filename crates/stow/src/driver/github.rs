use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;
use serde_json::json;

use crate::driver::{ObjectMeta, PutCondition, StorageDriver, StoredObject};
use crate::error::{Error, Result};

const DEFAULT_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Clone)]
pub struct GitHubConfig {
    pub owner: String,
    pub repo: String,
    pub branch: String,
    pub token: String,
    pub prefix: String,
    pub api_base: Option<String>,
}

pub struct GitHubDriver {
    cfg: GitHubConfig,
    api_base: String,
    agent: ureq::Agent,
}

#[derive(Deserialize)]
struct ContentResponse {
    sha: String,
    content: Option<String>,
}

#[derive(Deserialize)]
struct PutResponse {
    content: PutContentMeta,
}

#[derive(Deserialize)]
struct PutContentMeta {
    sha: String,
}

#[derive(Deserialize)]
struct TreeResponse {
    tree: Vec<TreeEntry>,
}

#[derive(Deserialize)]
struct TreeEntry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    sha: String,
}

impl GitHubDriver {
    pub fn new(cfg: GitHubConfig) -> Result<Self> {
        if cfg.owner.trim().is_empty() || cfg.repo.trim().is_empty() || cfg.token.trim().is_empty()
        {
            return Err(Error::InvalidArgument(
                "github owner, repo, and token must not be empty".into(),
            ));
        }
        let api_base = cfg
            .api_base
            .clone()
            .unwrap_or_else(|| DEFAULT_API_BASE.to_string())
            .trim_end_matches('/')
            .to_string();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            cfg,
            api_base,
            agent,
        })
    }

    fn full_path(&self, path: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        let k = path.trim_start_matches('/');
        if p.is_empty() {
            k.to_string()
        } else {
            format!("{p}/{k}")
        }
    }

    fn strip_prefix(&self, path: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        if p.is_empty() {
            path.to_string()
        } else {
            path.strip_prefix(&format!("{p}/"))
                .unwrap_or(path)
                .to_string()
        }
    }

    fn contents_url(&self, full_path: &str) -> String {
        format!(
            "{}/repos/{}/{}/contents/{}",
            self.api_base, self.cfg.owner, self.cfg.repo, full_path
        )
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.cfg.token)
    }
}

impl StorageDriver for GitHubDriver {
    fn get(&self, path: &str) -> Result<Option<StoredObject>> {
        let full = self.full_path(path);
        let url = format!("{}?ref={}", self.contents_url(&full), self.cfg.branch);
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &self.auth_header())
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "stow-sdk")
            .call()
            .map_err(|e| Error::Transport(e.to_string()))?;

        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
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
        let parsed: ContentResponse = serde_json::from_str(&body)?;
        let cleaned = parsed
            .content
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>();
        let data = B64
            .decode(cleaned)
            .map_err(|e| Error::Crypto(format!("invalid github base64 content: {e}")))?;
        Ok(Some(StoredObject {
            data,
            version: parsed.sha,
        }))
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        let full = self.full_path(path);
        let existing_sha = match cond {
            PutCondition::IfMatch(sha) => Some(sha.to_string()),
            PutCondition::IfAbsent => None,
            PutCondition::Always => self.get(path)?.map(|obj| obj.version),
        };

        let mut payload = json!({
            "message": format!("stow: update {full}"),
            "content": B64.encode(data),
            "branch": self.cfg.branch,
        });
        if let Some(sha) = existing_sha {
            payload["sha"] = json!(sha);
        }

        let mut resp = self
            .agent
            .put(&self.contents_url(&full))
            .header("Authorization", &self.auth_header())
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "stow-sdk")
            .send_json(payload)
            .map_err(|e| Error::Transport(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        if status == 409 || status == 422 {
            return Err(Error::PreconditionFailed(path.to_string()));
        }
        if !(200..300).contains(&status) {
            return Err(Error::Http {
                status,
                message: body,
            });
        }
        let parsed: PutResponse = serde_json::from_str(&body)?;
        Ok(parsed.content.sha)
    }

    fn delete(&self, path: &str) -> Result<()> {
        let Some(existing) = self.get(path)? else {
            return Ok(());
        };
        let full = self.full_path(path);
        let payload = json!({
            "message": format!("stow: delete {full}"),
            "sha": existing.version,
            "branch": self.cfg.branch,
        });
        let mut resp = self
            .agent
            .delete(&self.contents_url(&full))
            .header("Authorization", &self.auth_header())
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "stow-sdk")
            .force_send_body()
            .send_json(payload)
            .map_err(|e| Error::Transport(e.to_string()))?;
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
        let full_prefix = self.full_path(prefix);
        let url = format!(
            "{}/repos/{}/{}/git/trees/{}?recursive=1",
            self.api_base, self.cfg.owner, self.cfg.repo, self.cfg.branch
        );
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &self.auth_header())
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "stow-sdk")
            .call()
            .map_err(|e| Error::Transport(e.to_string()))?;

        let status = resp.status().as_u16();
        if status == 404 || status == 409 {
            return Ok(Vec::new());
        }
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
        let parsed: TreeResponse = serde_json::from_str(&body)?;
        let mut out: Vec<ObjectMeta> = parsed
            .tree
            .into_iter()
            .filter(|e| e.kind == "blob" && e.path.starts_with(&full_prefix))
            .map(|e| ObjectMeta {
                path: self.strip_prefix(&e.path),
                version: if e.sha.is_empty() { None } else { Some(e.sha) },
            })
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }
}
