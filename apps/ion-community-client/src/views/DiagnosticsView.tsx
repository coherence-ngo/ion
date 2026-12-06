import { Activity, Braces, ShieldQuestion } from "lucide-preact";
import type { RuntimeSnapshots } from "../domain/types";
import { CapabilityMatrix } from "../components/CapabilityMatrix";
import { Notice } from "../components/Notice";
import { StatusBadge } from "../components/StatusBadge";
import { ViewHeader } from "./ViewHeader";

interface DiagnosticsViewProps {
  snapshots: RuntimeSnapshots;
}

export function DiagnosticsView({ snapshots }: DiagnosticsViewProps) {
  return (
    <div class="view-stack diagnostics-view">
      <ViewHeader
        title="Diagnostics"
        description="Look up a verification result or see which actions this build supports."
        aside={<StatusBadge tone="informational">Reference only</StatusBadge>}
      />

      <Notice title="No record was evaluated">
        {snapshots.diagnostics.warning}
      </Notice>

      <section aria-labelledby="states-title">
        <div class="section-heading"><div><h2 id="states-title">Verification results</h2></div></div>
        <div class="diagnostic-list">
          {snapshots.diagnostics.states.map((state) => (
            <article class="diagnostic-row" key={state.key}>
              <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
              <p>{state.description}</p>
              <code>{state.key}</code>
            </article>
          ))}
        </div>
      </section>

      <section aria-labelledby="capabilities-title">
        <div class="section-heading">
          <div><h2 id="capabilities-title">Available actions</h2></div>
          <Braces size={20} aria-hidden="true" />
        </div>
        <CapabilityMatrix
          capabilities={snapshots.capabilities.capabilities}
          connectedReadOnly={snapshots.capabilities.connected_read_only}
          connectedLocalMutations={snapshots.capabilities.connected_local_mutations}
        />
      </section>

      <section class="evidence-note">
        <Activity size={19} aria-hidden="true" />
        <div><strong>Source</strong><span>{snapshots.capabilities.source}</span></div>
        <ShieldQuestion size={19} aria-hidden="true" />
        <div><strong>Formal Gates</strong><span>All ten formal checks remain open.</span></div>
      </section>
    </div>
  );
}
