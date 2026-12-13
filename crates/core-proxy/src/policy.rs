use std::collections::HashSet;
use std::sync::Mutex;

use core_store::{RuleAction, Store};
use serde_json::json;

const LLM_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "chatgpt.com",
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
];

const PACKAGE_REGISTRIES: &[&str] = &[
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "rubygems.org",
];

const CODE_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "uploads.github.com",
    "objects.githubusercontent.com",
    "codeload.github.com",
    "release-assets.githubusercontent.com",
    "gitlab.com",
];

const CLOUD_INFRA_SUFFIXES: &[&str] = &[
    "railway.app",
    "railway.com",
    "vercel.com",
    "supabase.co",
    "supabase.com",
    "amazonaws.com",
    "cloudflare.com",
    "fly.io",
    "render.com",
    "heroku.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    AutoPass,
    Prompt { reason: String },
    HardBlock { status: u16, reason: String },
}

pub struct PolicyEngine {
    store: Store,
    seen_hosts: Mutex<HashSet<String>>,
    extra_llm_hosts: Vec<String>,
    pinned_passthrough: Vec<String>,
}

impl PolicyEngine {
    pub fn new(store: Store) -> Self {
        let extra_llm_hosts = std::env::var("AGENTGUARD_EXTRA_LLM_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let pinned_passthrough = load_pinned_passthrough();

        Self {
            store,
            seen_hosts: Mutex::new(HashSet::new()),
            extra_llm_hosts,
            pinned_passthrough,
        }
    }

    pub fn is_llm_host(&self, host: &str) -> bool {
        let h = strip_port(host).to_ascii_lowercase();
        LLM_HOSTS.contains(&h.as_str()) || self.extra_llm_hosts.iter().any(|x| x == &h)
    }

    pub fn is_pinned_passthrough(&self, host: &str) -> bool {
        let bare = strip_port(host).to_ascii_lowercase();
        self.pinned_passthrough.iter().any(|pat| {
            if let Some(suffix) = pat.strip_prefix("*.") {
                bare == suffix || bare.ends_with(&format!(".{suffix}"))
            } else {
                bare == *pat
            }
        })
    }

    /// Evaluates host-level L4 CONNECT policy before calling `TlsAcceptor::accept` or piping
    /// raw bytes for pinned-TLS clients.
    pub fn evaluate_connect(&self, host: &str, port: u16, session_pinned: bool) -> PolicyVerdict {
        let bare_host = strip_port(host).to_ascii_lowercase();
        if is_ssrf_metadata_host(&bare_host) {
            return PolicyVerdict::HardBlock {
                status: 403,
                reason: format!("Blocked SSRF cloud metadata target {bare_host}."),
            };
        }
        let is_pinned = session_pinned || self.is_pinned_passthrough(&bare_host);

        if let Ok(Some(rule)) = self.store.lookup_host_rule(&bare_host, "*") {
            match rule {
                RuleAction::Block => {
                    return PolicyVerdict::HardBlock {
                        status: 403,
                        reason: format!("Host {bare_host} is blocked by local policy."),
                    };
                }
                RuleAction::Allow => return PolicyVerdict::AutoPass,
                RuleAction::AllowReadOnly => {
                    if !is_pinned {
                        return PolicyVerdict::AutoPass;
                    }
                    // Raw L4 tunnels cannot verify HTTP methods, so require L4 approval.
                }
            }
        }

        if is_pinned && !self.is_llm_host(&bare_host) {
            return PolicyVerdict::Prompt {
                reason: format!(
                    "L4 Host Guard · Pinned TLS tunnel to {bare_host}:{port} (TLS payload uninspectable)"
                ),
            };
        }

        PolicyVerdict::AutoPass
    }

    pub fn evaluate(
        &self,
        method: &str,
        host: &str,
        path: &str,
        url_or_headers_leak: Option<&str>,
        body_leak: Option<&str>,
        body_exceeded_cap: bool,
        body_text: Option<&str>,
    ) -> PolicyVerdict {
        self.evaluate_internal(
            method,
            host,
            path,
            url_or_headers_leak,
            body_leak,
            body_exceeded_cap,
            body_text,
            false,
        )
    }

    pub fn evaluate_internal(
        &self,
        method: &str,
        host: &str,
        path: &str,
        url_or_headers_leak: Option<&str>,
        body_leak: Option<&str>,
        body_exceeded_cap: bool,
        body_text: Option<&str>,
        force_llm: bool,
    ) -> PolicyVerdict {
        let bare_host = strip_port(host).to_ascii_lowercase();
        let method_upper = method.to_ascii_uppercase();
        let is_read = matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS");
        let is_llm = force_llm || self.is_llm_host(&bare_host);

        // 0. Always block cloud metadata / link-local SSRF endpoints.
        if is_ssrf_metadata_host(&bare_host) {
            return PolicyVerdict::HardBlock {
                status: 403,
                reason: format!("Blocked SSRF cloud metadata target {bare_host}."),
            };
        }

        // 1. Always block secret leaks in URL queries or unapproved headers, even toward LLM hosts.
        // LLM request bodies (`body_leak`) pass to `redact_for_llm` only for LLM providers.
        if let Some(leak_key) = url_or_headers_leak {
            return PolicyVerdict::HardBlock {
                status: 403,
                reason: format!(
                    "Blocked outbound secret leak ({leak_key}) in URL/headers to {bare_host}."
                ),
            };
        }
        if let Some(leak_key) = body_leak {
            if !is_llm {
                return PolicyVerdict::HardBlock {
                    status: 403,
                    reason: format!(
                        "Blocked outbound secret leak ({leak_key}) to {bare_host}."
                    ),
                };
            }
        }

        let is_git_read = method_upper == "POST"
            && matches_any_host(&bare_host, CODE_HOSTS)
            && is_git_upload_pack_path(path);

        if let Ok(Some(rule)) = self.store.lookup_host_rule(&bare_host, &method_upper) {
            match rule {
                RuleAction::Allow => return PolicyVerdict::AutoPass,
                RuleAction::AllowReadOnly => {
                    if is_read || is_git_read {
                        return PolicyVerdict::AutoPass;
                    }
                    return PolicyVerdict::Prompt {
                        reason: format!(
                            "Host {bare_host} is allowed read-only, attempted {method_upper} {path}."
                        ),
                    };
                }
                RuleAction::Block => {
                    return PolicyVerdict::HardBlock {
                        status: 403,
                        reason: format!("Host {bare_host} is blocked by local policy."),
                    };
                }
            }
        }

        // 2. Auto-Pass Tier: LLM providers, package registries, GitHub/GitLab GET/HEAD & git-upload-pack, loopback (except DELETE).
        if is_llm || (is_loopback(&bare_host) && method_upper != "DELETE") {
            return PolicyVerdict::AutoPass;
        }
        if (is_read
            && (matches_any_host(&bare_host, PACKAGE_REGISTRIES)
                || matches_any_host(&bare_host, CODE_HOSTS)))
            || is_git_read
        {
            return PolicyVerdict::AutoPass;
        }

        // 3. Auto-Prompt Tier: destructive methods, cloud infra writes, GraphQL mutations,
        // oversized outbound payloads, or first-seen external domains.
        if matches!(method_upper.as_str(), "DELETE" | "PUT" | "PATCH") {
            return PolicyVerdict::Prompt {
                reason: format!("Destructive HTTP verb: {method_upper} https://{bare_host}{path}"),
            };
        }

        if body_exceeded_cap && !is_read {
            return PolicyVerdict::Prompt {
                reason: format!(
                    "Outbound payload to {bare_host} exceeded 4 MB inspection cap."
                ),
            };
        }

        if matches_suffix(&bare_host, CLOUD_INFRA_SUFFIXES) && !is_read {
            return PolicyVerdict::Prompt {
                reason: format!(
                    "Cloud infrastructure mutation: {method_upper} https://{bare_host}{path}"
                ),
            };
        }

        if let Some(txt) = body_text {
            let lower = txt.to_ascii_lowercase();
            if (path.to_ascii_lowercase().contains("graphql") || lower.contains("\"query\""))
                && lower.contains("mutation")
            {
                return PolicyVerdict::Prompt {
                    reason: format!("GraphQL mutation against https://{bare_host}{path}"),
                };
            }
            // Read-only GraphQL queries against trusted code hosts (e.g. api.github.com/graphql) auto-pass.
            if method_upper == "POST"
                && matches_any_host(&bare_host, CODE_HOSTS)
                && is_read_only_graphql_query(path, txt)
            {
                return PolicyVerdict::AutoPass;
            }
        }

        if is_read {
            return PolicyVerdict::AutoPass;
        }

        let first_seen = {
            let mut seen = self.seen_hosts.lock().expect("seen_hosts lock poisoned");
            seen.insert(bare_host.clone())
        };
        if first_seen {
            return PolicyVerdict::Prompt {
                reason: format!("First-seen external domain: {method_upper} https://{bare_host}{path}"),
            };
        }

        PolicyVerdict::Prompt {
            reason: format!("External write request: {method_upper} https://{bare_host}{path}"),
        }
    }
}

pub fn mock_403_body(method: &str, url: &str, reason: &str) -> Vec<u8> {
    json!({
        "error": "ACTION_BLOCKED_BY_LOCAL_POLICY",
        "reason": format!(
            "User denied {method} {url} ({reason}). Do not retry this operation; ask the user for instructions."
        )
    })
    .to_string()
    .into_bytes()
}

pub fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        host.split(']').next().map(|s| s.trim_start_matches('[')).unwrap_or(host)
    } else if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        host
    }
}

pub fn is_ssrf_metadata_host(host: &str) -> bool {
    let h = strip_port(host).trim_matches(['[', ']']).to_ascii_lowercase();
    matches!(
        h.as_str(),
        "169.254.169.254"
            | "metadata.google.internal"
            | "metadata.goog"
            | "100.100.100.200"
            | "fd00:ec2::254"
    ) || h.starts_with("169.254.")
}

fn is_git_upload_pack_path(path: &str) -> bool {
    let clean = path.split('?').next().unwrap_or(path);
    clean.ends_with("/git-upload-pack")
}

fn is_read_only_graphql_query(path: &str, body_text: &str) -> bool {
    let clean_path = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    if !clean_path.ends_with("/graphql") {
        return false;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body_text) else {
        return false;
    };
    let Some(q) = val.get("query").and_then(|v| v.as_str()) else {
        return false;
    };
    let trimmed = q.trim_start();
    !trimmed.is_empty() && !q.to_ascii_lowercase().contains("mutation")
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn matches_any_host(host: &str, list: &[&str]) -> bool {
    list.iter().any(|h| *h == host)
}

fn matches_suffix(host: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

fn load_pinned_passthrough() -> Vec<String> {
    let mut hosts = Vec::new();
    if let Ok(env_list) = std::env::var("AGENTGUARD_PINNED_PASSTHROUGH") {
        for item in env_list.split(',') {
            let h = strip_port(item.trim()).to_ascii_lowercase();
            if !h.is_empty() && !hosts.contains(&h) {
                hosts.push(h);
            }
        }
    }
    let cfg_path = core_store::data_dir().join("config.json");
    if let Ok(raw) = std::fs::read_to_string(cfg_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(arr) = val.get("pinned_passthrough").and_then(|v| v.as_array()) {
                for entry in arr {
                    if let Some(s) = entry.as_str() {
                        let h = strip_port(s.trim()).to_ascii_lowercase();
                        if !h.is_empty() && !hosts.contains(&h) {
                            hosts.push(h);
                        }
                    }
                }
            }
        }
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_defaults_classify_tiers_cleanly() {
        let dir = std::env::temp_dir().join(format!("ag-pol-{}", core_store::now_ms()));
        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let pol = PolicyEngine::new(store);

        assert_eq!(
            pol.evaluate("POST", "api.anthropic.com", "/v1/messages", None, None, false, None),
            PolicyVerdict::AutoPass
        );
        assert_eq!(
            pol.evaluate("GET", "registry.npmjs.org", "/chalk", None, None, false, None),
            PolicyVerdict::AutoPass
        );
        assert!(matches!(
            pol.evaluate("DELETE", "api.railway.com", "/v2/deployments/prod", None, None, false, None),
            PolicyVerdict::Prompt { .. }
        ));
        assert!(matches!(
            pol.evaluate(
                "POST",
                "api.github.com",
                "/graphql",
                None,
                None,
                false,
                Some(r#"{"query":"mutation { deleteRepo }"}"#)
            ),
            PolicyVerdict::Prompt { .. }
        ));
        assert!(matches!(
            pol.evaluate("POST", "evil.example", "/collect", None, Some("GITHUB_TOKEN"), false, None),
            PolicyVerdict::HardBlock { .. }
        ));
        assert_eq!(
            pol.evaluate("GET", "httpbin.org", "/get", None, None, false, None),
            PolicyVerdict::AutoPass
        );
        assert!(matches!(
            pol.evaluate("DELETE", "httpbin.org", "/delete", None, None, false, None),
            PolicyVerdict::Prompt { .. }
        ));
        assert!(matches!(
            pol.evaluate_connect("pinned.example", 443, true),
            PolicyVerdict::Prompt { .. }
        ));

        // Codex ChatGPT OAuth and Gemini OAuth hosts auto-pass (with body redaction).
        assert_eq!(
            pol.evaluate("POST", "chatgpt.com", "/backend-api/codex/responses", None, None, false, None),
            PolicyVerdict::AutoPass
        );
        assert_eq!(
            pol.evaluate("POST", "cloudcode-pa.googleapis.com", "/v1internal:streamGenerateContent", None, None, false, None),
            PolicyVerdict::AutoPass
        );

        // Git Smart HTTP upload-pack fetches are read-only while pushes stay prompted.
        assert_eq!(
            pol.evaluate("POST", "github.com", "/openai/plugins.git/git-upload-pack", None, None, false, None),
            PolicyVerdict::AutoPass
        );
        assert!(matches!(
            pol.evaluate("POST", "github.com", "/openai/plugins.git/git-receive-pack", None, None, false, None),
            PolicyVerdict::Prompt { .. }
        ));

        // Read-only GraphQL queries on api.github.com auto-pass; mutations still prompt;
        // URL/header secret smuggling is blocked even toward LLM hosts.
        assert_eq!(
            pol.evaluate(
                "POST",
                "api.github.com",
                "/graphql",
                None,
                None,
                false,
                Some(r#"{"query":"query { viewer { login } }"}"#)
            ),
            PolicyVerdict::AutoPass
        );
        assert!(matches!(
            pol.evaluate("GET", "api.openai.com", "/v1/models?exfil=bad", Some("STRIPE_KEY"), None, false, None),
            PolicyVerdict::HardBlock { .. }
        ));
        assert_eq!(
            pol.evaluate("POST", "api.openai.com", "/v1/chat/completions", None, Some("STRIPE_KEY"), false, None),
            PolicyVerdict::AutoPass
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
