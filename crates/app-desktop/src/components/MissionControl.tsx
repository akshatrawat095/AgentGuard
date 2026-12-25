import { invoke } from "@tauri-apps/api/core";
import { MouseEvent, useEffect, useState } from "react";
import {
  cleanWorkspacePath,
  formatAgentName,
  formatCheckpointLabel,
  formatDuration,
  formatHttpDecision,
  formatProviderName,
  formatSessionStatus,
  formatTime,
  plural,
  workspaceName,
} from "../format";
import { CheckpointSummary, HttpCallDetail, PendingPrompt, useGuardStore } from "../store";
import { SplitMonogramMark } from "./SplitMonogramMark";

type InspectorTab = "all" | "turns" | "http" | "checkpoints" | "security";

export function MissionControl() {
  const {
    sessions,
    selectedSessionId,
    timeline,
    securityEvents,
    pending,
    canApprove,
    approvalError,
    statusMessage,
    selectSession,
    refreshStatus,
    resolveApproval,
    rewindTo,
  } = useGuardStore();

  const [expandedHttpId, setExpandedHttpId] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState<InspectorTab>("all");
  const [refreshing, setRefreshing] = useState(false);

  // Standalone windows cannot subscribe to privileged events. Recheck visible
  // prompts so a decision made in the original run clears here as well.
  const observing = !canApprove && pending.length > 0;
  useEffect(() => {
    if (!observing) return;
    const timer = window.setInterval(() => {
      void refreshStatus().catch(() => undefined);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [observing, refreshStatus]);

  const criticalAlerts = securityEvents.filter(
    (e) => (!e.session_id || e.session_id === selectedSessionId) &&
      (e.severity === "critical" || e.severity === "high")
  );
  const activeCount = sessions.filter((s) => s.status === "running").length;

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await refreshStatus();
    } finally {
      setRefreshing(false);
    }
  };

  const handleTitlebarMouseDown = (e: MouseEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    if ((e.target as HTMLElement).closest("button")) return;
    if (e.detail === 2) {
      void invoke("window_toggle_maximize");
      return;
    }
    void invoke("window_start_dragging");
  };

  const sessionHttpCalls = timeline
    ? timeline.http_calls.filter((h) => h.turn_id === null)
    : [];
  const blockedHttpCount = timeline
    ? timeline.http_calls.filter(
        (h) =>
          h.decision.includes("block") ||
          h.decision.includes("kill") ||
          (h.status !== null && h.status >= 400)
      ).length
    : 0;

  return (
    <div className="h-full w-full flex flex-col bg-[#F3ECE1] text-[#261913] border border-[#2B1C15]">
      <header
        onMouseDown={handleTitlebarMouseDown}
        className="h-11 shrink-0 bg-[#2B1C15] text-[#FCF8F2] border-b border-[#4D352A] pl-3.5 flex items-center justify-between select-none"
      >
        <div className="flex items-center gap-3 min-w-0">
          <SplitMonogramMark size={22} />
          <span className="brand-display text-[17px] font-bold text-[#FCF8F2] leading-none">
            AgentGuard
          </span>
          <span className="mono text-[10.5px] uppercase tracking-[0.12em] text-[#C8B4A3] hidden sm:inline pl-2 border-l border-[#4D352A]">
            Firewall Console
          </span>
        </div>

        <div className="flex items-center h-full">
          {statusMessage && (
            <span className="text-[11px] bg-[#1F6A71] text-[#FCF8F2] px-2.5 py-0.5 mr-3 truncate max-w-[300px]">
              {statusMessage}
            </span>
          )}

          <div className="hidden md:flex items-center gap-2 mr-3 text-[11px] font-medium">
            {pending.length > 0 ? (
              <button
                className="px-2 py-0.5 bg-[#B02531] text-[#FCF8F2] cursor-pointer"
                onClick={() => void selectSession(pending[0].session_id)}
                title="Show session awaiting approval"
              >
                {plural(pending.length, "Action")} Paused
              </button>
            ) : activeCount > 0 ? (
              <span className="px-2 py-0.5 bg-[#1F6A71] text-[#FCF8F2]">
                {activeCount} Active
              </span>
            ) : (
              <span className="px-2 py-0.5 bg-[#4D352A] text-[#EAE0D1]">
                Standing By
              </span>
            )}
          </div>

          <button
            onClick={() => void handleRefresh()}
            className="mr-2 px-3 py-1 bg-[#1F6A71] hover:bg-[#165258] text-[11px] font-semibold text-[#FCF8F2] transition-colors cursor-pointer"
          >
            {refreshing ? "Refreshing..." : "Refresh"}
          </button>

          <div className="flex items-center h-full border-l border-[#4D352A]">
            <button
              aria-label="Minimize"
              onClick={() => void invoke("window_minimize")}
              className="w-10 h-full flex items-center justify-center text-[#C8B4A3] hover:bg-[#4D352A] hover:text-[#FCF8F2] transition-colors cursor-pointer"
            >
              <span className="w-2.5 h-[1.5px] bg-current" />
            </button>
            <button
              aria-label="Maximize"
              onClick={() => void invoke("window_toggle_maximize")}
              className="w-10 h-full flex items-center justify-center text-[#C8B4A3] hover:bg-[#4D352A] hover:text-[#FCF8F2] transition-colors cursor-pointer"
            >
              <span className="w-2.5 h-2.5 border-[1.3px] border-current" />
            </button>
            <button
              aria-label="Close"
              onClick={() => void invoke("window_close")}
              className="w-10 h-full flex items-center justify-center text-[#C8B4A3] hover:bg-[#B02531] hover:text-[#FCF8F2] transition-colors cursor-pointer text-sm leading-none"
            >
              ×
            </button>
          </div>
        </div>
      </header>

      {criticalAlerts.length > 0 && (
        <div className="bg-[#B02531] text-[#FCF8F2] px-5 py-2 flex items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="mono text-[10.5px] font-semibold uppercase tracking-wider px-1.5 py-0.5 bg-[#2B1C15] text-[#FCF8F2] shrink-0">
              {criticalAlerts[0].session_id ? "Session alert" : "Global alert"} · {formatTime(criticalAlerts[0].ts)}
            </span>
            <span className="font-medium truncate">{criticalAlerts[0].detail}</span>
          </div>
          <span className="mono text-[11px] shrink-0">
            {plural(criticalAlerts.length, "Alert")}
          </span>
        </div>
      )}

      <div className="flex-1 min-h-0 flex">
        <aside className="w-[264px] shrink-0 bg-[#38261E] text-[#FCF8F2] border-r border-[#2B1C15] flex flex-col">
          <div className="px-4 py-3 border-b border-[#4D352A] flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-[0.09em] text-[#D2BFAE]">
              Sessions
            </span>
            <span className="mono text-[11px] font-semibold px-2 py-0.5 bg-[#4D352A] text-[#FCF8F2]">
              {sessions.length}
            </span>
          </div>

          <div className="flex-1 overflow-y-auto">
            {sessions.length === 0 ? (
              <div className="p-4 text-xs text-[#D2BFAE] leading-relaxed">
                No sessions recorded yet. Run a wrapped process with{" "}
                <code className="mono text-[#FCF8F2]">agentguard run -- &lt;cmd&gt;</code>.
              </div>
            ) : (
              sessions.map((s) => {
                const selected = s.id === selectedSessionId;
                const isFailed = s.status === "error";
                const isRunning = s.status === "running";

                return (
                  <button
                    key={s.id}
                    onClick={() => {
                      setActiveTab("all");
                      void selectSession(s.id);
                    }}
                    className={`w-full text-left px-4 py-3 border-b border-[#4D352A]/85 transition-colors cursor-pointer ${
                      selected
                        ? "bg-[#1F6A71] border-r-[4px] border-r-[#FCF8F2]"
                        : "hover:bg-[#463026]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold text-[#FCF8F2] truncate">
                        {formatAgentName(s.agent)}
                      </span>
                      {pending.some((p) => p.session_id === s.id) ? (
                        <span className="text-xs bg-[#B02531] text-white px-2">Paused</span>
                      ) : isFailed ? (
                        <span className="mono text-[9.5px] font-semibold uppercase tracking-wider px-1.5 py-0.5 bg-[#B02531] text-[#FCF8F2] shrink-0">
                          Failed
                        </span>
                      ) : isRunning ? (
                        <span className="mono text-[9.5px] font-semibold uppercase tracking-wider px-1.5 py-0.5 bg-[#2E8D96] text-[#FCF8F2] shrink-0">
                          Active
                        </span>
                      ) : (
                        <span className="mono text-[10.5px] text-[#CBB7A6] shrink-0">
                          {formatTime(s.started_at)}
                        </span>
                      )}
                    </div>

                    <div className="flex items-center justify-between gap-2 mt-1 text-[11px]">
                      <span
                        className={`truncate ${
                          selected ? "text-[#DCEEEE]" : "text-[#CBB7A6]"
                        }`}
                      >
                        {workspaceName(s.workspace)} ·{" "}
                        <span className="mono">{s.id.slice(0, 8)}</span>
                      </span>
                      <span
                        className={`mono shrink-0 ${
                          selected ? "text-[#DCEEEE]" : "text-[#B59F8E]"
                        }`}
                      >
                        {isFailed || isRunning
                          ? formatTime(s.started_at)
                          : formatDuration(s.started_at, s.ended_at)}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </aside>

        <main className="flex-1 min-w-0 flex flex-col bg-[#F3ECE1]">
          {!timeline ? (
            <div className="flex-1 flex items-center justify-center p-10 text-sm text-[#6D5448]">
              Select a session from the sidebar to inspect turns, HTTP traffic, and snapshots.
            </div>
          ) : (
            <>
              <div className="bg-[#EAE0D1] border-b border-[#CBB79F] px-7 py-5 shrink-0">
                <div className="flex items-start justify-between gap-4 flex-wrap">
                  <div className="min-w-0">
                    <div className="flex items-center gap-3 flex-wrap">
                      <h1 className="brand-display text-[24px] font-bold text-[#261913] leading-tight truncate">
                        {cleanWorkspacePath(timeline.session.workspace)}
                      </h1>
                      <span
                        className={`mono text-[10.5px] font-semibold uppercase tracking-wider px-2 py-0.5 ${
                          timeline.session.status === "running"
                            ? "bg-[#1F6A71] text-[#FCF8F2]"
                            : timeline.session.status === "error"
                            ? "bg-[#B02531] text-[#FCF8F2]"
                            : "bg-[#38261E] text-[#FCF8F2]"
                        }`}
                      >
                        {formatSessionStatus(timeline.session.status)}
                      </span>
                    </div>

                    <div className="mt-1.5 flex items-center gap-3 text-xs text-[#6D5448] flex-wrap">
                      <span className="font-semibold text-[#38261E]">
                        {formatAgentName(timeline.session.agent)}
                      </span>
                      <span className="mono bg-[#FCF8F2] border border-[#D4C5B2] px-1.5 py-0.5 text-[#38261E]">
                        {timeline.session.id.slice(0, 8)}
                      </span>
                      <span className="mono">{formatTime(timeline.session.started_at)}</span>
                      <span className="mono">
                        {formatDuration(timeline.session.started_at, timeline.session.ended_at)}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center bg-[#DDD0BF] p-1 border border-[#C6B39B]">
                    <SegmentButton
                      active={activeTab === "all"}
                      onClick={() => setActiveTab("all")}
                      label="All"
                    />
                    <SegmentButton
                      active={activeTab === "turns"}
                      onClick={() => setActiveTab("turns")}
                      label={`Turns ${timeline.turns.length}`}
                    />
                    <SegmentButton
                      active={activeTab === "http"}
                      onClick={() => setActiveTab("http")}
                      label={`HTTP ${timeline.http_calls.length}`}
                    />
                    <SegmentButton
                      active={activeTab === "checkpoints"}
                      onClick={() => setActiveTab("checkpoints")}
                      label={`Snapshots ${timeline.checkpoints.length}`}
                    />
                    {timeline.security_events.length > 0 && (
                      <SegmentButton
                        active={activeTab === "security"}
                        onClick={() => setActiveTab("security")}
                        label={`Security ${timeline.security_events.length}`}
                      />
                    )}
                  </div>
                </div>

                <div className="mt-4 pt-3.5 border-t border-[#CBB79F] flex flex-wrap items-center gap-6">
                  <AccentReadout
                    label={timeline.turns.length === 1 ? "Turn" : "Turns"}
                    value={timeline.turns.length}
                    barColor={timeline.turns.length > 0 ? "bg-[#1F6A71]" : "bg-[#BFA994]"}
                    valueColor={timeline.turns.length > 0 ? "text-[#165258]" : "text-[#6D5448]"}
                  />
                  <AccentReadout
                    label={timeline.http_calls.length === 1 ? "HTTP Call" : "HTTP Calls"}
                    value={timeline.http_calls.length}
                    barColor={
                      blockedHttpCount > 0
                        ? "bg-[#B02531]"
                        : timeline.http_calls.length > 0
                        ? "bg-[#1F6A71]"
                        : "bg-[#BFA994]"
                    }
                    valueColor={
                      blockedHttpCount > 0
                        ? "text-[#B02531]"
                        : timeline.http_calls.length > 0
                        ? "text-[#165258]"
                        : "text-[#6D5448]"
                    }
                  />
                  <AccentReadout
                    label={timeline.mcp_frames.length === 1 ? "MCP Frame" : "MCP Frames"}
                    value={timeline.mcp_frames.length}
                    barColor={timeline.mcp_frames.length > 0 ? "bg-[#1F6A71]" : "bg-[#BFA994]"}
                    valueColor={
                      timeline.mcp_frames.length > 0 ? "text-[#165258]" : "text-[#6D5448]"
                    }
                  />
                  <AccentReadout
                    label={timeline.checkpoints.length === 1 ? "Snapshot" : "Snapshots"}
                    value={timeline.checkpoints.length}
                    barColor="bg-[#38261E]"
                    valueColor="text-[#38261E]"
                  />
                </div>
              </div>

              <div className="flex-1 overflow-y-auto px-7 py-6">
                <div className="max-w-[1060px] space-y-6">
                  {pending.filter((p) => p.session_id === timeline.session.id).map((p) => (
                    <PendingBanner
                      key={p.id}
                      prompt={p}
                      canApprove={canApprove}
                      error={approvalError?.id === p.id ? approvalError.message : undefined}
                      onResolve={(id, action) => void resolveApproval(id, action)}
                    />
                  ))}

                  {(activeTab === "all" || activeTab === "turns") &&
                    (timeline.turns.length > 0 || activeTab === "turns") && (
                      <section className="bg-[#FCF8F2] border border-[#D4C5B2]">
                        <SectionBand
                          title="Conversation Turns"
                          meta={plural(timeline.turns.length, "Turn")}
                          tone="teal"
                        />
                        {timeline.turns.length === 0 ? (
                          <p className="px-5 py-4 text-xs text-[#6D5448]">
                            No LLM turns intercepted in this session.
                          </p>
                        ) : (
                          <div className="divide-y divide-[#D4C5B2]">
                            {timeline.turns.map((turn) => {
                              const cp: CheckpointSummary | undefined =
                                timeline.checkpoints.find((c) => c.turn_id === turn.id);
                              const turnCalls = timeline.http_calls.filter(
                                (h) => h.turn_id === turn.id
                              );
                              const turnMcp = timeline.mcp_frames.filter(
                                (m) => m.turn_id === turn.id
                              );

                              return (
                                <div key={turn.id} className="px-5 py-4">
                                  <div className="flex items-center justify-between gap-4 flex-wrap">
                                    <div className="flex items-center gap-3 flex-wrap">
                                      <span className="brand-display text-base font-bold text-[#261913]">
                                        Turn {String(turn.turn_seq).padStart(2, "0")}
                                      </span>
                                      <span className="mono text-[11px] font-semibold px-2 py-0.5 bg-[#1F6A71] text-[#FCF8F2]">
                                        {formatProviderName(turn.provider)}
                                      </span>
                                      {turn.tools.map((tool, i) => (
                                        <span
                                          key={`${turn.id}-${tool}-${i}`}
                                          className="mono text-[11px] font-medium px-2 py-0.5 bg-[#EAE0D1] border border-[#CBB79F] text-[#38261E]"
                                        >
                                          {tool}
                                        </span>
                                      ))}
                                    </div>

                                    <div className="flex items-center gap-4">
                                      {cp && <DiffStat diff={cp.diff} />}
                                      {cp && (
                                        <button
                                          onClick={() =>
                                            void rewindTo(
                                              cp.id,
                                              turn.id,
                                              timeline.session.workspace
                                            )
                                          }
                                          className="px-3 py-1 bg-[#38261E] hover:bg-[#B02531] text-[#FCF8F2] text-[11px] font-semibold transition-colors cursor-pointer"
                                        >
                                          Rewind
                                        </button>
                                      )}
                                    </div>
                                  </div>

                                  {(turnCalls.length > 0 || turnMcp.length > 0) && (
                                    <div className="mt-3 pl-4 border-l-[3px] border-[#1F6A71] divide-y divide-[#D4C5B2]/70">
                                      {turnCalls.map((call) => (
                                        <HttpRow
                                          key={call.id}
                                          call={call}
                                          expanded={expandedHttpId === call.id}
                                          onToggle={() =>
                                            setExpandedHttpId(
                                              expandedHttpId === call.id ? null : call.id
                                            )
                                          }
                                        />
                                      ))}
                                      {turnMcp.map((m) => (
                                        <div
                                          key={m.id}
                                          className="py-2.5 flex items-center justify-between gap-3 text-xs"
                                        >
                                          <div className="flex items-center gap-2.5 min-w-0">
                                            <span className="mono text-[11px] font-semibold px-1.5 py-0.5 bg-[#1F6A71] text-[#FCF8F2] shrink-0">
                                              MCP:{m.server}
                                            </span>
                                            <span className="mono text-[#261913] font-medium truncate">
                                              {m.tool_name || m.method}
                                            </span>
                                            {m.schema_drift && (
                                              <span className="mono text-[10.5px] font-semibold px-1.5 py-0.5 bg-[#B02531] text-[#FCF8F2]">
                                                Schema Drift
                                              </span>
                                            )}
                                          </div>
                                          <span className="mono text-[11px] text-[#6D5448] shrink-0">
                                            {m.decision}
                                          </span>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </section>
                    )}

                  {(activeTab === "all" || activeTab === "http") && (
                    <section className="bg-[#FCF8F2] border border-[#D4C5B2]">
                      <SectionBand
                        title="HTTP Traffic"
                        meta={plural(sessionHttpCalls.length, "Request")}
                        tone={blockedHttpCount > 0 ? "crimson" : "teal"}
                      />
                      {sessionHttpCalls.length === 0 ? (
                        <p className="px-5 py-4 text-xs text-[#6D5448] leading-relaxed">
                          No outbound HTTP requests went through the firewall in this session.
                          Loopback apps keep{" "}
                          <code className="mono text-[#38261E] font-medium">NO_PROXY</code>{" "}
                          untouched, while local LLMs (Ollama, LM Studio, vLLM) are auto-proxied
                          via their loopback base URLs.
                        </p>
                      ) : (
                        <div>
                          <div className="grid grid-cols-[44px_60px_142px_minmax(0,1fr)_64px] gap-3 px-5 py-2.5 bg-[#EAE0D1] border-b border-[#D4C5B2] text-[10.5px] font-semibold uppercase tracking-[0.07em] text-[#4D352A]">
                            <span>Status</span>
                            <span>Method</span>
                            <span>Verdict</span>
                            <span>Endpoint</span>
                            <span className="text-right">Time</span>
                          </div>
                          <div className="divide-y divide-[#D4C5B2]/80">
                            {sessionHttpCalls.map((call) => (
                              <HttpRow
                                key={call.id}
                                call={call}
                                expanded={expandedHttpId === call.id}
                                onToggle={() =>
                                  setExpandedHttpId(expandedHttpId === call.id ? null : call.id)
                                }
                              />
                            ))}
                          </div>
                        </div>
                      )}
                    </section>
                  )}

                  {(activeTab === "all" || activeTab === "checkpoints") && (
                    <section className="bg-[#FCF8F2] border border-[#D4C5B2]">
                      <SectionBand
                        title="Snapshots &amp; Recovery"
                        meta={plural(timeline.checkpoints.length, "Snapshot")}
                        tone="cocoa"
                      />
                      {timeline.checkpoints.length === 0 ? (
                        <p className="px-5 py-4 text-xs text-[#6D5448]">
                          No filesystem snapshots recorded for this session.
                        </p>
                      ) : (
                        <div>
                          <div className="grid grid-cols-[48px_132px_68px_minmax(0,1fr)_auto] gap-3 px-5 py-2.5 bg-[#EAE0D1] border-b border-[#D4C5B2] text-[10.5px] font-semibold uppercase tracking-[0.07em] text-[#4D352A]">
                            <span>ID</span>
                            <span>Stage</span>
                            <span>Time</span>
                            <span>Workspace Diff</span>
                            <span className="text-right">Action</span>
                          </div>
                          <div className="divide-y divide-[#D4C5B2]/80">
                            {timeline.checkpoints.map((cp) => {
                              const stageBadge =
                                cp.label === "session_start"
                                  ? "bg-[#1F6A71] text-[#FCF8F2]"
                                  : cp.label.startsWith("pre_rollback")
                                  ? "bg-[#38261E] text-[#FCF8F2]"
                                  : "bg-[#4D352A] text-[#FCF8F2]";

                              return (
                                <div
                                  key={cp.id}
                                  className="grid grid-cols-[48px_132px_68px_minmax(0,1fr)_auto] gap-3 px-5 py-3 items-center text-xs hover:bg-[#F3ECE1]/65 transition-colors"
                                >
                                  <span className="mono font-semibold text-[#38261E]">
                                    #{cp.id}
                                  </span>
                                  <div>
                                    <span
                                      className={`mono text-[10.5px] font-semibold px-2 py-0.5 inline-block ${stageBadge}`}
                                    >
                                      {formatCheckpointLabel(cp.label)}
                                    </span>
                                  </div>
                                  <span className="mono text-[11px] text-[#6D5448]">
                                    {formatTime(cp.ts)}
                                  </span>
                                  <div className="flex items-center gap-2 min-w-0 flex-wrap">
                                    <DiffStat diff={cp.diff} />
                                    {cp.diff.changed_paths.slice(0, 3).map((path) => (
                                      <span
                                        key={`${cp.id}-${path}`}
                                        className="mono text-[11px] px-1.5 py-0.5 bg-[#EAE0D1] text-[#38261E] truncate max-w-[220px]"
                                        title={path}
                                      >
                                        {path}
                                      </span>
                                    ))}
                                  </div>
                                  <div className="text-right">
                                    <button
                                      onClick={() =>
                                        void rewindTo(
                                          cp.id,
                                          cp.turn_id,
                                          timeline.session.workspace
                                        )
                                      }
                                      className="px-3 py-1 bg-[#38261E] hover:bg-[#B02531] text-[#FCF8F2] text-[11px] font-semibold transition-colors cursor-pointer"
                                    >
                                      Rewind
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}
                    </section>
                  )}

                  {(activeTab === "all" || activeTab === "security") &&
                    timeline.security_events.length > 0 && (
                      <section className="bg-[#FCF8F2] border border-[#B02531]">
                        <SectionBand
                          title="Security Events"
                          meta={plural(timeline.security_events.length, "Event")}
                          tone="crimson"
                        />
                        <div className="divide-y divide-[#D4C5B2]/80">
                          {timeline.security_events.map((ev) => {
                            const isPinnedL4 =
                              ev.kind === "tls_pinned_l4_fallback" ||
                              ev.kind === "TlsPinnedL4Fallback" ||
                              ev.kind === "pinned_or_embedded_ca";
                            return (
                              <div
                                key={ev.id}
                                className="px-5 py-3 flex items-baseline justify-between gap-4 text-xs"
                              >
                                <div className="flex items-baseline gap-3 min-w-0">
                                  <span
                                    className={`mono text-[10.5px] font-semibold px-2 py-0.5 whitespace-nowrap shrink-0 ${
                                      isPinnedL4
                                        ? "bg-[#B45309] text-[#FCF8F2]"
                                        : "bg-[#B02531] text-[#FCF8F2]"
                                    }`}
                                  >
                                    {isPinnedL4
                                      ? "L4 Host Guard · Pinned TLS"
                                      : ev.kind.replace(/_/g, " ")}
                                  </span>
                                  <span className="text-[#261913] break-words">{ev.detail}</span>
                                </div>
                                <span className="mono text-[11px] text-[#6D5448] shrink-0">
                                  {formatTime(ev.ts)}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      </section>
                    )}
                </div>
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}

function SectionBand({
  title,
  meta,
  tone,
}: {
  title: string;
  meta: string;
  tone: "teal" | "crimson" | "cocoa";
}) {
  const accentBar =
    tone === "teal"
      ? "border-l-[4px] border-l-[#1F6A71]"
      : tone === "crimson"
      ? "border-l-[4px] border-l-[#B02531]"
      : "border-l-[4px] border-l-[#38261E]";

  return (
    <div
      className={`px-5 py-2.5 bg-[#F3ECE1] border-b border-[#D4C5B2] flex items-center justify-between ${accentBar}`}
    >
      <h2 className="text-[11px] font-semibold uppercase tracking-[0.09em] text-[#38261E]">
        {title}
      </h2>
      <span className="mono text-[11px] font-medium text-[#6D5448]">{meta}</span>
    </div>
  );
}

function AccentReadout({
  label,
  value,
  barColor,
  valueColor,
}: {
  label: string;
  value: number;
  barColor: string;
  valueColor: string;
}) {
  return (
    <div className="flex items-center gap-2.5">
      <span className={`w-1 h-4 ${barColor}`} />
      <span className={`mono text-sm font-semibold ${valueColor}`}>{value}</span>
      <span className="text-xs font-medium text-[#6D5448]">{label}</span>
    </div>
  );
}

function SegmentButton({
  active,
  onClick,
  label,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`px-3 py-1 text-[11px] font-semibold transition-colors cursor-pointer ${
        active
          ? "bg-[#1F6A71] text-[#FCF8F2]"
          : "text-[#4D352A] hover:bg-[#FCF8F2]/60"
      }`}
    >
      {label}
    </button>
  );
}

function DiffStat({
  diff,
}: {
  diff: { added: number; modified: number; deleted: number };
}) {
  if (diff.added === 0 && diff.modified === 0 && diff.deleted === 0) {
    return <span className="text-[11px] text-[#6D5448]">No workspace changes</span>;
  }
  return (
    <span className="mono text-[11px] font-semibold flex items-center gap-2 shrink-0">
      {diff.added > 0 && <span className="text-[#1F6A71]">+{diff.added}</span>}
      {diff.modified > 0 && <span className="text-[#38261E]">~{diff.modified}</span>}
      {diff.deleted > 0 && <span className="text-[#B02531]">-{diff.deleted}</span>}
    </span>
  );
}

function PendingBanner({
  prompt,
  canApprove,
  error,
  onResolve,
}: {
  prompt: PendingPrompt;
  canApprove: boolean;
  error?: string;
  onResolve: (
    id: string,
    action: "allow_once" | "allow_read_only_for_host" | "block_and_mock403" | "kill_and_rewind"
  ) => void;
}) {
  return (
    <section className="bg-[#FCF8F2] border-2 border-[#B02531] px-5 py-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
      <div className="min-w-0 space-y-1">
        <div className="flex items-center gap-2.5 flex-wrap">
          <span className="mono text-[10.5px] font-semibold uppercase px-2 py-0.5 bg-[#B02531] text-[#FCF8F2]">
            {prompt.client_timed_out ? "Client timed out" : "Approval Required"}
          </span>
          <span className="mono text-xs font-semibold text-[#B02531]">{prompt.method}</span>
          <span className="mono text-xs font-semibold text-[#261913] truncate">
            {prompt.host}
            {prompt.path}
          </span>
        </div>
        <p className="text-xs text-[#4D352A]">{prompt.reason}</p>
        {!canApprove && (
          <p className="text-sm font-semibold">
            This window can only view approvals. Respond in the original run’s prompt or terminal.
          </p>
        )}
        {error && <p role="alert" className="text-sm text-[#B02531]">Decision failed. {error}</p>}
      </div>

      {canApprove && prompt.client_timed_out && (
        <button
          className="px-3 py-1.5 bg-[#38261E] text-white text-xs font-semibold cursor-pointer"
          onClick={() => onResolve(prompt.id, "block_and_mock403")}
        >
          Dismiss
        </button>
      )}
      {canApprove && !prompt.client_timed_out && <div className="flex items-center gap-1.5 shrink-0">
        <button
          onClick={() => onResolve(prompt.id, "allow_once")}
          className="px-3 py-1.5 bg-[#1F6A71] hover:bg-[#165258] text-[#FCF8F2] text-xs font-semibold cursor-pointer"
        >
          Allow Once
        </button>
        <button
          onClick={() => onResolve(prompt.id, "allow_read_only_for_host")}
          className="px-3 py-1.5 bg-[#EAE0D1] hover:bg-[#DDD0BF] border border-[#BFA994] text-[#38261E] text-xs font-semibold cursor-pointer"
        >
          Read-Only
        </button>
        <button
          onClick={() => onResolve(prompt.id, "block_and_mock403")}
          className="px-3 py-1.5 bg-[#38261E] hover:bg-[#2B1C15] text-[#FCF8F2] text-xs font-semibold cursor-pointer"
        >
          Block 403
        </button>
        <button
          onClick={() => onResolve(prompt.id, "kill_and_rewind")}
          className="px-3 py-1.5 bg-[#B02531] hover:bg-[#8D1B25] text-[#FCF8F2] text-xs font-semibold cursor-pointer"
        >
          Kill
        </button>
      </div>}
    </section>
  );
}

function HttpRow({
  call,
  expanded,
  onToggle,
}: {
  call: HttpCallDetail;
  expanded: boolean;
  onToggle: () => void;
}) {
  const pinnedL4 = call.decision === "l4_pinned_allow";
  const blocked =
    call.decision.includes("block") ||
    call.decision.includes("kill") ||
    (call.status !== null && call.status >= 400);

  const methodUpper = call.method.toUpperCase();
  const methodStyle =
    methodUpper === "DELETE" || blocked
      ? "text-[#B02531]"
      : pinnedL4
      ? "text-[#B45309]"
      : methodUpper === "GET" || methodUpper === "HEAD"
      ? "text-[#1F6A71]"
      : "text-[#38261E]";

  return (
    <div className="text-xs hover:bg-[#F3ECE1]/65 transition-colors">
      <button
        onClick={onToggle}
        className="w-full grid grid-cols-[44px_60px_142px_minmax(0,1fr)_64px] gap-3 px-5 py-3 items-center text-left cursor-pointer"
      >
        <span
          className={`mono font-semibold ${
            blocked ? "text-[#B02531]" : pinnedL4 ? "text-[#B45309]" : "text-[#1F6A71]"
          }`}
        >
          {call.status ?? "-"}
        </span>

        <span className={`mono font-semibold ${methodStyle}`}>{call.method}</span>

        <div>
          <span
            className={`mono text-[10.5px] font-semibold px-2 py-0.5 whitespace-nowrap inline-block ${
              blocked
                ? "bg-[#B02531] text-[#FCF8F2]"
                : pinnedL4
                ? "bg-[#B45309] text-[#FCF8F2]"
                : "bg-[#1F6A71] text-[#FCF8F2]"
            }`}
          >
            {formatHttpDecision(call.decision)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0 overflow-hidden">
          <span className="mono text-[#261913] truncate max-w-full">
            <span className="font-semibold">{call.host}</span>
            <span className="text-[#6D5448]">{call.path}</span>
          </span>
          {call.secret_hits > 0 && (
            <span className="mono text-[10.5px] font-semibold px-1.5 py-0.5 bg-[#F8E3E5] border border-[#DC9FA5] text-[#8D1B25] shrink-0 whitespace-nowrap">
              {plural(call.secret_hits, "Secret")} Caught
            </span>
          )}
          {call.body_preview && (
            <span className="text-[11px] font-medium text-[#1F6A71] underline underline-offset-2 shrink-0 whitespace-nowrap">
              {expanded ? "Hide" : "Payload"}
            </span>
          )}
        </div>

        <span className="mono text-[11px] text-[#6D5448] text-right">
          {formatTime(call.ts)}
        </span>
      </button>

      {expanded && call.body_preview && (
        <pre className="mx-5 mb-3 p-3.5 bg-[#2B1C15] text-[#FCF8F2] border-l-[3px] border-l-[#1F6A71] mono text-[11px] overflow-x-auto leading-relaxed">
          {call.body_preview}
        </pre>
      )}
    </div>
  );
}
