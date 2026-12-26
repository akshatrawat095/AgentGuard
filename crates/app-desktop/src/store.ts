import { create } from "zustand";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export type UiMode = "toast" | "mission-control";

export interface PendingPrompt {
  id: string;
  session_id: string;
  method: string;
  host: string;
  path: string;
  reason: string;
  secret_hits: number;
  client_timed_out: boolean;
  received_at_ms?: number;
}

export interface SessionRecord {
  id: string;
  agent: string;
  workspace: string;
  started_at: number;
  ended_at: number | null;
  status: string;
}

export interface SecurityEvent {
  id: number;
  session_id: string | null;
  ts: number;
  kind: string;
  severity: string;
  detail: string;
}

export interface TurnRecord {
  id: number;
  session_id: string;
  turn_seq: number;
  provider: string;
  started_at: number;
  completed_at: number | null;
  tools: string[];
}

export interface HttpCallDetail {
  id: number;
  session_id: string;
  turn_id: number | null;
  ts: number;
  method: string;
  host: string;
  path: string;
  status: number | null;
  decision: string;
  secret_hits: number;
  body_preview: string | null;
}

export interface McpFrameDetail {
  id: number;
  session_id: string;
  turn_id: number | null;
  ts: number;
  server: string;
  method: string;
  tool_name: string | null;
  decision: string;
  schema_drift: boolean;
}

export interface CheckpointSummary {
  id: number;
  turn_id: number | null;
  label: string;
  ts: number;
  diff: {
    added: number;
    modified: number;
    deleted: number;
    changed_paths: string[];
  };
  db_states_json: string;
}

export interface SessionTimeline {
  session: SessionRecord;
  turns: TurnRecord[];
  http_calls: HttpCallDetail[];
  mcp_frames: McpFrameDetail[];
  checkpoints: CheckpointSummary[];
  security_events: SecurityEvent[];
}

export type ApprovalAction =
  | "allow_once"
  | "allow_read_only_for_host"
  | "allow_all_for_host"
  | "block_and_mock403"
  | "kill_and_rewind";

interface GuardState {
  mode: UiMode;
  canApprove: boolean;
  approvalError: { id: string; message: string } | null;
  activeSessions: number;
  sessions: SessionRecord[];
  selectedSessionId: string | null;
  timeline: SessionTimeline | null;
  pending: PendingPrompt[];
  securityEvents: SecurityEvent[];
  statusMessage: string | null;
  init: () => Promise<void>;
  refreshStatus: () => Promise<void>;
  selectSession: (id: string) => Promise<void>;
  resolveApproval: (id: string, action: ApprovalAction) => Promise<void>;
  preApproveRetry: (prompt: PendingPrompt) => Promise<void>;
  rewindTo: (checkpointId: number | null, turnId: number | null, workspace: string) => Promise<void>;
}

// A slow status response must never undo a newer decision or stream event.
let statusSequence = 0;
let appliedStatus = 0;
let timelineSequence = 0;
let appliedTimeline = 0;
const deciding = new Set<string>();

export const useGuardStore = create<GuardState>((set, get) => ({
  mode: "mission-control",
  canApprove: false,
  approvalError: null,
  activeSessions: 0,
  sessions: [],
  selectedSessionId: null,
  timeline: null,
  pending: [],
  securityEvents: [],
  statusMessage: null,

  init: async () => {
    const boot = await invoke<{ mode: UiMode; session_id: string | null; can_approve: boolean }>("get_boot_config");
    set({ mode: boot.mode, selectedSessionId: boot.session_id, canApprove: boot.can_approve });

    await listen<{
      event: string;
      id?: string;
      session_id?: string;
      kind?: string;
      severity?: string;
      detail?: string;
      method?: string;
      host?: string;
      path?: string;
      reason?: string;
      secret_hits?: number;
      client_timed_out?: boolean;
    }>("ag-stream-event", async (e) => {
      const payload = e.payload;
      if (payload.event.startsWith("approval_")) appliedStatus = ++statusSequence;
      if (payload.event === "approval_required" && payload.id) {
        const nextPrompt: PendingPrompt = {
          id: payload.id,
          session_id: payload.session_id || "",
          method: payload.method || "POST",
          host: payload.host || "",
          path: payload.path || "/",
          reason: payload.reason || "",
          secret_hits: payload.secret_hits || 0,
          client_timed_out: Boolean(payload.client_timed_out),
          received_at_ms: Date.now(),
        };
        set((s) => ({
          pending: [...s.pending.filter((p) => p.id !== nextPrompt.id), nextPrompt],
        }));
      } else if (payload.event === "approval_client_timed_out" && payload.id) {
        set((s) => ({
          pending: s.pending.map((p) =>
            p.id === payload.id ? { ...p, client_timed_out: true } : p
          ),
        }));
      } else if (payload.event === "approval_resolved" && payload.id) {
        set((s) => ({
          pending: s.pending.filter((p) => p.id !== payload.id),
        }));
      } else if (payload.event === "turn_updated") {
        const sid = get().selectedSessionId;
        if (sid && payload.session_id === sid) {
          await get().selectSession(sid);
        }
      } else if (payload.event === "security_alert") {
        await get().refreshStatus();
      }
    });

    await get().refreshStatus();
  },

  refreshStatus: async () => {
    const sequence = ++statusSequence;
    const st = await invoke<{
      active_sessions: number;
      sessions: SessionRecord[];
      pending: PendingPrompt[];
      security_events: SecurityEvent[];
    }>("fetch_status");
    if (sequence < appliedStatus) return;
    appliedStatus = sequence;

    const now = Date.now();
    const withTs = st.pending.map((p) => ({
      ...p,
      received_at_ms: p.received_at_ms ?? now,
    }));

    const curSelected = get().selectedSessionId;
    const nextSelected = curSelected ?? withTs[0]?.session_id ?? st.sessions[0]?.id ?? null;

    set({
      activeSessions: st.active_sessions,
      sessions: st.sessions,
      pending: withTs,
      securityEvents: st.security_events,
      selectedSessionId: nextSelected,
    });

    if (nextSelected && get().mode === "mission-control") {
      await get().selectSession(nextSelected);
    }
  },

  selectSession: async (id: string) => {
    const sequence = ++timelineSequence;
    set((s) => ({ selectedSessionId: id, timeline: s.timeline?.session.id === id ? s.timeline : null }));
    const tl = await invoke<SessionTimeline | null>("fetch_timeline", { sessionId: id });
    if (get().selectedSessionId === id && sequence > appliedTimeline) {
      appliedTimeline = sequence;
      set({ timeline: tl });
    }
  },

  resolveApproval: async (id: string, action: ApprovalAction) => {
    const prompt = get().pending.find(p => p.id === id);
    if (!get().canApprove || deciding.has(id) || !prompt) return;
    deciding.add(id);
    set({ approvalError: null });
    try {
      await invoke("resolve_approval", { id, action });
    } catch (error) {
      set({ approvalError: { id, message: String(error) } });
      await get().refreshStatus().catch(() => undefined);
      return;
    } finally {
      deciding.delete(id);
    }
    appliedStatus = ++statusSequence;
    set((s) => ({
      pending: s.pending.filter((p) => p.id !== id),
    }));
    await get().refreshStatus().catch(() => set({ statusMessage: "Decision sent. Refresh to update." }));
    // IPC acknowledges the decision before the proxy commits the HTTP row.
    // Never replay the action or switch back to a session the user has left.
    if (get().mode === "mission-control" && !prompt.client_timed_out) {
      const sid = prompt.session_id;
      window.setTimeout(() => {
        if (get().selectedSessionId === sid) {
          void get().selectSession(sid).catch(() => set({ statusMessage: "Refresh to update the timeline." }));
        }
      }, 600);
    }
  },

  preApproveRetry: async (prompt: PendingPrompt) => {
    const { id, host, method } = prompt;
    if (!get().canApprove || deciding.has(id) || !get().pending.some(p => p.id === id && p.client_timed_out)) return;
    deciding.add(id);
    set({ approvalError: null });
    try {
      await invoke("add_host_rule", { host, method, action: "allow" });
    } catch (error) {
      set({ approvalError: { id, message: String(error) } });
      return;
    } finally {
      deciding.delete(id);
    }
    set({ statusMessage: `Pre-approved ${method} ${host} for retry` });
    await get().resolveApproval(id, "block_and_mock403");
  },

  rewindTo: async (checkpointId, turnId, workspace) => {
    const res = await invoke<{
      pre_rollback_checkpoint_id: number;
      restored_files: number;
      deleted_files: number;
      preserved_databases: number;
      elapsed_ms: number;
    }>("trigger_rollback", {
      checkpointId,
      turnId,
      workspace,
    });
    set({
      statusMessage: `Rewound in ${res.elapsed_ms} ms (${res.restored_files} restored, ${res.deleted_files} deleted, ${res.preserved_databases} databases left untouched, safety cp #${res.pre_rollback_checkpoint_id})`,
    });
    const sid = get().selectedSessionId;
    if (sid) {
      await get().selectSession(sid);
    }
  },
}));
