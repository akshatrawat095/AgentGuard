use std::collections::HashSet;
use std::sync::Mutex;

use core_store::{RuleAction, Store};
use serde_json::json;

const LLM_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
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
}

impl PolicyEngine {
    pub fn new(store: Store) -> Self {
        let extra_llm_hosts = std::env::var("AGENTGUARD_EXTRA_LLM_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            store,
            seen_hosts: Mutex::new(HashSet::new()),
            extra_llm_hosts,
        }
    }

    pub fn is_llm_host(&self, host: &str) -> bool {
        let h = strip_port(host).to_ascii_lowercase();
        LLM_HOSTS.contains(&h.as_str()) || self.extra_llm_hosts.iter().any(|x| x == &h)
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

        // 1. Learned per-host rules take immediate precedence (except raw secret leaks to untrusted hosts).
        if let Some(leak_key) = url_or_headers_leak.or(body_leak) {
            if !is_llm {
                return PolicyVerdict::HardBlock {
                    status: 403,
                    reason: format!(
                        "Blocked outbound secret leak ({leak_key}) to {bare_host}."
                    ),
                };
            }
        }

        if let Ok(Some(rule)) = self.store.lookup_host_rule(&bare_host, &method_upper) {
            match rule {
                RuleAction::Allow => return PolicyVerdict::AutoPass,
                RuleAction::AllowReadOnly => {
                    if is_read {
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

        // 2. Auto-Pass Tier: LLM providers, package registries, GitHub/GitLab GET/HEAD, loopback (except DELETE).
        if is_llm || (is_loopback(&bare_host) && method_upper != "DELETE") {
            return PolicyVerdict::AutoPass;
        }
        if is_read
            && (matches_any_host(&bare_host, PACKAGE_REGISTRIES)
                || matches_any_host(&bare_host, CODE_HOSTS))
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

        if is_read {
            PolicyVerdict::AutoPass
        } else {
            PolicyVerdict::Prompt {
                reason: format!("External write request: {method_upper} https://{bare_host}{path}"),
            }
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
        host
    } else {
        host.split(':').next().unwrap_or(host)
    }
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

        let _ = std::fs::remove_dir_all(&dir);
    }
}
