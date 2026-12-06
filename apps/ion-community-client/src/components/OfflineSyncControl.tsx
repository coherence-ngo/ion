import { Clock3, Pause, RadioTower, ShieldAlert } from "lucide-preact";
import {
  offlineSyncPresentation,
  offlineSyncTimestamp,
} from "../domain/offlineSyncOperations";
import type { OfflineSyncSnapshot } from "../domain/types";
import { StatusBadge } from "./StatusBadge";
import "../views/sharing.css";

interface OfflineSyncControlProps {
  snapshot: OfflineSyncSnapshot | null;
  native: boolean;
  busy: boolean;
  pausing: boolean;
  failure: string | null;
  onPause: () => void;
}

function AbsoluteTime({ value }: { value: number }) {
  const time = offlineSyncTimestamp(value);
  return time.dateTime ? <time dateTime={time.dateTime}>{time.label}</time> : <span>{time.label}</span>;
}

export function OfflineSyncControl({
  snapshot,
  native,
  busy,
  pausing,
  failure,
  onPause,
}: OfflineSyncControlProps) {
  const presentation = snapshot
    ? offlineSyncPresentation(snapshot.state, snapshot.armed)
    : {
        label: native ? "Inspecting offline synchronisation" : "Offline sync unavailable",
        detail: native
          ? "Waiting for a fail-closed native runtime snapshot."
          : "The browser preview cannot arm custody or provider operations.",
        tone: "neutral" as const,
        action: "none" as const,
      };

  // Idle, healthy and preview states render one quiet line. The full panel is
  // reserved for armed, blocked, contradictory or failed runtime states.
  const idle =
    !failure &&
    presentation.action !== "pause" &&
    presentation.tone !== "danger" &&
    !snapshot?.target;

  if (idle) {
    const idleSummary = !native
      ? "Offline sync is unavailable in this browser preview."
      : snapshot
        ? `${presentation.label} — ${presentation.detail}`
        : "Offline sync is waiting for the first native runtime snapshot.";
    return (
      <p class="sharing-quiet-bar" role="status">
        <RadioTower size={15} aria-hidden="true" />
        <span>{idleSummary}</span>
        {snapshot?.warning ? <small>{snapshot.warning}</small> : null}
      </p>
    );
  }

  return (
    <section class="offline-sync-control" aria-labelledby="offline-sync-control-title">
      <div class="offline-sync-control__lead">
        <span class="offline-sync-control__mark" aria-hidden="true"><RadioTower size={20} /></span>
        <div>
          <span class="eyebrow">While Ion is open</span>
          <h2 id="offline-sync-control-title">Offline sync</h2>
        </div>
        <StatusBadge tone={presentation.tone}>{presentation.label}</StatusBadge>
      </div>

      <div class="offline-sync-control__runtime" role="status" aria-live="polite" aria-atomic="true">
        <p>{presentation.detail}</p>
        {snapshot?.target ? (
          <dl>
            <div><dt>Selected provider</dt><dd>{snapshot.target.operatorLabel}</dd></div>
            <div><dt>Endpoint origin</dt><dd><code>{snapshot.target.endpointOrigin}</code></dd></div>
            <div><dt>Target EventId</dt><dd><code>{snapshot.target.targetEventId}</code></dd></div>
            <div><dt>Session write attempts</dt><dd>{snapshot.sessionWriteAttempts} / {snapshot.maxSessionWriteAttempts}</dd></div>
            <div><dt>Last transition</dt><dd><AbsoluteTime value={snapshot.lastTransitionAtMs} /></dd></div>
            {snapshot.nextAttemptAtMs !== null ? (
              <div><dt>Next bounded operation</dt><dd><AbsoluteTime value={snapshot.nextAttemptAtMs} /></dd></div>
            ) : null}
            {snapshot.reasonCode ? <div><dt>Reason code</dt><dd><code>{snapshot.reasonCode}</code></dd></div> : null}
            {snapshot.lastHttpStatus !== null ? <div><dt>Last unsigned HTTP status</dt><dd>{snapshot.lastHttpStatus}</dd></div> : null}
            {snapshot.lastRefusalCode ? <div><dt>Last unsigned refusal code</dt><dd><code>{snapshot.lastRefusalCode}</code></dd></div> : null}
          </dl>
        ) : (
          <small>Arm one target from its reviewed provider disclosure below. Opening this screen, inspecting evidence or a network change never arms it.</small>
        )}
      </div>

      <div class="offline-sync-control__footer">
        <p>
          <ShieldAlert size={16} aria-hidden="true" />
          <span>
            App process only: leaving this screen stops status polling but does not pause the worker.
            Process quit or restart, vault lock, custody or journal change disarms it; mobile
            suspension may stop work. It never arms or resumes by itself.
          </span>
        </p>
        {presentation.action === "pause" ? (
          <button class="secondary-button" disabled={!native || busy} onClick={onPause}>
            <Pause size={16} aria-hidden="true" />
            {pausing
              ? "Pausing…"
              : busy
                ? "Pause after current operation"
                : "Pause offline synchronisation"}
          </button>
        ) : (
          <span class="offline-sync-control__quiet"><Clock3 size={15} aria-hidden="true" /> No background countdown</span>
        )}
      </div>

      {snapshot?.warning ? <small class="offline-sync-control__warning">{snapshot.warning}</small> : null}
      {failure ? <p class="field-error" role="alert">{failure}</p> : null}
    </section>
  );
}
