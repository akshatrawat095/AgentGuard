import { useEffect, useRef, useState } from "react";
import { ApprovalAction, PendingPrompt, useGuardStore } from "../store";
import { SplitMonogramMark } from "./SplitMonogramMark";

const HUD_KEY_GRACE_MS = 400;

export function ToastHud() {
  const pending = useGuardStore((s) => s.pending);
  const approvalError = useGuardStore((s) => s.approvalError);
  const resolveApproval = useGuardStore((s) => s.resolveApproval);
  const preApproveRetry = useGuardStore((s) => s.preApproveRetry);
  const active: PendingPrompt | undefined = pending[0];

  const [nowMs, setNowMs] = useState(Date.now());
  const readyAtMsRef = useRef(0);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 250);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!active) return;
    readyAtMsRef.current = Date.now() + HUD_KEY_GRACE_MS;
    const onKeyDown = (e: KeyboardEvent) => {
      if (Date.now() < readyAtMsRef.current) {
        return;
      }
      if (active.client_timed_out) {
        if (e.key === "1") {
          void preApproveRetry(active);
        } else if (e.key === "Escape") {
          void resolveApproval(active.id, "block_and_mock403");
        }
        return;
      }
      const map: Record<string, ApprovalAction> = {
        "1": "allow_once",
        "2": "allow_read_only_for_host",
        "3": "block_and_mock403",
        Escape: "kill_and_rewind",
      };
      const act = map[e.key];
      if (act) {
        e.preventDefault();
        void resolveApproval(active.id, act);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [active, resolveApproval, preApproveRetry]);

  if (!active) {
    return (
      <div className="h-full w-full bg-[#FCF8F2] border border-[#2B1C15] flex flex-col justify-between">
        <div className="h-9 bg-[#2B1C15] px-3.5 flex items-center justify-between text-[#FCF8F2]">
          <div className="flex items-center gap-2">
            <SplitMonogramMark size={18} />
            <span className="brand-display font-bold text-sm tracking-tight">AgentGuard</span>
          </div>
          <span className="mono text-[11px] px-2 py-0.5 bg-[#1F6A71] text-[#FCF8F2]">
            ACTIVE
          </span>
        </div>
        <div className="px-4 py-3 text-xs text-[#6D5448]">
          Runtime firewall standing by. No outbound requests awaiting approval.
        </div>
      </div>
    );
  }

  const elapsedSec = Math.max(
    0,
    Math.floor((nowMs - (active.received_at_ms ?? nowMs)) / 1000)
  );
  const timerWarn = elapsedSec >= 20 && !active.client_timed_out;

  return (
    <div className="h-full w-full bg-[#FCF8F2] border border-[#2B1C15] flex flex-col justify-between">
      <div className="h-9 bg-[#2B1C15] px-3.5 flex items-center justify-between gap-2 border-b border-[#4D352A]">
        <div className="flex items-center gap-2.5 min-w-0">
          <SplitMonogramMark size={18} />
          <span className="brand-display font-bold text-[13.5px] text-[#FCF8F2] truncate">
            {active.client_timed_out
              ? "Client Timed Out"
              : "Outbound Action Paused"}
          </span>
          {pending.length > 1 && (
            <span className="mono text-[10px] px-1.5 py-0.5 bg-[#4D352A] text-[#FCF8F2]">
              1 / {pending.length}
            </span>
          )}
        </div>
        <span
          className={`mono text-xs shrink-0 px-2 py-0.5 ${
            active.client_timed_out
              ? "bg-[#4D352A] text-[#FCF8F2]"
              : timerWarn
              ? "bg-[#B02531] text-[#FCF8F2] font-semibold"
              : "bg-[#B02531] text-[#FCF8F2] font-medium"
          }`}
        >
          {elapsedSec}s
        </span>
      </div>

      <div className="px-4 py-2.5 space-y-1.5 text-xs flex-1 flex flex-col justify-center bg-[#FCF8F2]">
        <div className="flex items-baseline gap-3">
          <span className="w-12 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-[#6D5448]">
            Sess
          </span>
          <span className="mono text-[12px] font-medium text-[#38261E] truncate">
            {active.session_id.slice(0, 8)}
          </span>
        </div>

        <div className="flex items-baseline gap-3">
          <span className="w-12 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-[#6D5448]">
            Target
          </span>
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={`mono text-[10.5px] font-semibold px-1.5 py-0.5 shrink-0 ${
                active.method.toUpperCase() === "DELETE"
                  ? "bg-[#B02531] text-[#FCF8F2]"
                  : "bg-[#38261E] text-[#FCF8F2]"
              }`}
            >
              {active.method}
            </span>
            <span className="mono text-[12px] font-semibold text-[#261913] truncate">
              {active.host}
              {active.path}
            </span>
          </div>
        </div>

        <div className="flex items-baseline gap-3">
          <span className="w-12 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-[#6D5448]">
            Rule
          </span>
          {approvalError?.id === active.id ? (
            <span role="alert" className="text-xs text-[#B02531] truncate" title={approvalError.message}>
              Decision failed. {approvalError.message}
            </span>
          ) : active.secret_hits > 0 ? (
            <span className="text-[12px] font-semibold text-[#B02531] truncate">
              {active.secret_hits} secret pattern intercepted
            </span>
          ) : (
            <span className="text-[12px] text-[#38261E] truncate" title={active.reason}>
              {active.reason}
            </span>
          )}
        </div>
      </div>

      <div className="bg-[#EAE0D1] border-t border-[#D4C5B2] px-3.5 py-2.5">
        {active.client_timed_out ? (
          <div className="grid grid-cols-2 gap-2">
            <button
              onClick={() => void preApproveRetry(active)}
              className="px-3 py-1.5 bg-[#1F6A71] hover:bg-[#165258] text-[#FCF8F2] text-xs font-semibold transition-colors cursor-pointer flex items-center justify-center gap-1.5"
            >
              <span className="mono text-[10px] opacity-80">[1]</span>
              <span>Pre-Approve Retry</span>
            </button>
            <button
              onClick={() => void resolveApproval(active.id, "block_and_mock403")}
              className="px-3 py-1.5 bg-[#38261E] hover:bg-[#2B1C15] text-[#FCF8F2] text-xs font-medium transition-colors cursor-pointer flex items-center justify-center gap-1.5"
            >
              <span className="mono text-[10px] opacity-80">[Esc]</span>
              <span>Dismiss</span>
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-4 gap-1.5">
            <button
              onClick={() => void resolveApproval(active.id, "allow_once")}
              className="px-2 py-1.5 bg-[#1F6A71] hover:bg-[#165258] text-[#FCF8F2] text-[11px] font-semibold transition-colors cursor-pointer flex items-center justify-center gap-1"
            >
              <span className="mono text-[10px] opacity-80">1</span>
              <span>Allow</span>
            </button>
            <button
              onClick={() => void resolveApproval(active.id, "allow_read_only_for_host")}
              className="px-2 py-1.5 bg-[#FCF8F2] hover:bg-[#F3ECE1] border border-[#BFA994] text-[#38261E] text-[11px] font-semibold transition-colors cursor-pointer flex items-center justify-center gap-1"
            >
              <span className="mono text-[10px] text-[#6D5448]">2</span>
              <span>Read-Only</span>
            </button>
            <button
              onClick={() => void resolveApproval(active.id, "block_and_mock403")}
              className="px-2 py-1.5 bg-[#38261E] hover:bg-[#2B1C15] text-[#FCF8F2] text-[11px] font-semibold transition-colors cursor-pointer flex items-center justify-center gap-1"
            >
              <span className="mono text-[10px] opacity-80">3</span>
              <span>Block 403</span>
            </button>
            <button
              onClick={() => void resolveApproval(active.id, "kill_and_rewind")}
              className="px-2 py-1.5 bg-[#B02531] hover:bg-[#8D1B25] text-[#FCF8F2] text-[11px] font-semibold transition-colors cursor-pointer flex items-center justify-center gap-1"
            >
              <span className="mono text-[10px] opacity-80">Esc</span>
              <span>Kill</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
