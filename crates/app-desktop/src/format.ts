export function cleanWorkspacePath(raw: string): string {
  if (raw.startsWith("\\\\?\\UNC\\")) {
    return "\\\\" + raw.slice(8);
  }
  if (raw.startsWith("\\\\?\\")) {
    return raw.slice(4);
  }
  return raw;
}

export function workspaceName(raw: string): string {
  const cleaned = cleanWorkspacePath(raw).replace(/[\\/]+$/, "");
  const parts = cleaned.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || cleaned || "workspace";
}

export function formatTime(epochMs: number | null | undefined): string {
  if (!epochMs) return "--:--:--";
  try {
    return new Date(epochMs).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return "--:--:--";
  }
}

export function formatDuration(startMs: number, endMs: number | null): string {
  if (!endMs || endMs < startMs) return "active";
  const sec = Math.max(0, Math.round((endMs - startMs) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${min}m ${rem}s`;
}

export function plural(count: number, singular: string, pluralForm?: string): string {
  return `${count} ${count === 1 ? singular : pluralForm ?? `${singular}s`}`;
}

export function formatAgentName(raw: string): string {
  const base = raw.split(/[\\/]/).pop()?.replace(/\.(exe|cmd|bat)$/i, "") || raw;
  const lower = base.toLowerCase();
  if (lower === "node" || lower === "nodejs") return "Node.js";
  if (lower === "python" || lower === "python3") return "Python";
  if (lower === "claude") return "Claude Code";
  if (lower === "gemini") return "Gemini CLI";
  if (lower === "codex") return "Codex";
  return base.charAt(0).toUpperCase() + base.slice(1);
}

export function formatSessionStatus(status: string): string {
  if (status === "running") return "Active";
  if (status === "exited") return "Completed";
  if (status === "error") return "Failed";
  return status;
}

export function formatProviderName(provider: string): string {
  const lower = provider.toLowerCase();
  if (lower === "anthropic") return "Anthropic";
  if (lower === "openai") return "OpenAI";
  if (lower === "gemini") return "Gemini";
  if (lower === "ollama") return "Ollama";
  if (lower === "custom") return "Local / Custom";
  return provider;
}

export function formatCheckpointLabel(label: string): string {
  if (label === "session_start") return "Baseline";
  if (label === "session_end") return "Session End";
  if (label === "pre_tool_exec") return "Pre-Tool Guard";
  if (label === "pre_rollback") return "Safety Backup";
  if (label.startsWith("pre_rollback_to_")) {
    return `Safety Backup (#${label.slice("pre_rollback_to_".length)})`;
  }
  return label.replace(/_/g, " ");
}

export function formatHttpDecision(decision: string): string {
  if (decision === "blocked_403") return "Blocked 403";
  if (decision === "hard_block") return "Blocked Policy";
  if (decision === "kill_and_rewind") return "Session Killed";
  if (decision === "l4_pinned_allow") return "L4 Host Guard · Pinned TLS";
  if (decision === "allow") return "Allowed";
  return decision.replace(/_/g, " ");
}
