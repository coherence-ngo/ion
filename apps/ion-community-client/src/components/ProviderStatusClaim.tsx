import { Clock3, ShieldQuestion } from "lucide-preact";
import {
  providerAdmissionIsCurrent,
  providerAdmissionLabel,
  providerStatusPresentation,
  providerTimestampLabel,
} from "../domain/providerOperations";
import type { ProviderBindingSnapshot } from "../domain/types";
import { StatusBadge } from "./StatusBadge";

interface ProviderStatusClaimProps {
  binding: ProviderBindingSnapshot;
  nowMs: number;
}

export function ProviderStatusClaim({ binding, nowMs }: ProviderStatusClaimProps) {
  const presentation = providerStatusPresentation(binding, nowMs);
  const status = binding.status;
  const admission = binding.admission;
  const admissionCurrent = providerAdmissionIsCurrent(binding, nowMs);

  return (
    <section class="provider-status-claim" aria-label="Attributed provider status">
      <div class="provider-status-claim__heading">
        <span class="provider-status-claim__icon" aria-hidden="true">
          {presentation.fresh ? <Clock3 size={19} /> : <ShieldQuestion size={19} />}
        </span>
        <div>
          <span class="eyebrow">Expiring provider statement</span>
          <strong>{binding.operatorLabel}</strong>
        </div>
        <StatusBadge tone={presentation.tone}>{presentation.label}</StatusBadge>
      </div>

      <p>{presentation.detail}</p>

      {status ? (
        <dl class="provider-status-claim__facts">
          <div><dt>Mode claimed</dt><dd>{status.mode.replace("_", " ")}</dd></div>
          <div><dt>Readiness claimed</dt><dd>{status.ready ? "ready" : "not ready"}</dd></div>
          <div><dt>Write state claimed</dt><dd>{status.acceptingWrites ? "accepting writes" : "not accepting writes"}</dd></div>
          <div><dt>Admission</dt><dd>{providerAdmissionLabel(binding, nowMs)}</dd></div>
          <div><dt>Observed time claimed</dt><dd>{providerTimestampLabel(status.observedAtMs)}</dd></div>
          <div><dt>Checked on this device</dt><dd>{providerTimestampLabel(status.checkedAtMs)}</dd></div>
          <div><dt>Claim expires</dt><dd>{providerTimestampLabel(status.expiresAtMs)}</dd></div>
          <div><dt>Retention enforcement</dt><dd>{status.retentionEnforcement.replaceAll("_", " ")}</dd></div>
          <div><dt>Exit drill claim</dt><dd>{status.lastCatastrophicExitDrill ?? "None declared"}</dd></div>
        </dl>
      ) : (
        <small>No signed status document is present in this view.</small>
      )}

      {status ? (
        <details class="provider-status-claim__details">
          <summary>Review provider-reported capacity and limitations</summary>
          <dl>
            <div><dt>Status schema</dt><dd><code>{status.schema}</code></dd></div>
            <div><dt>Bound manifest payload</dt><dd><code>{status.providerManifestPayloadSha256}</code></dd></div>
            <div><dt>Events reported</dt><dd>{status.counts.events.toLocaleString()}</dd></div>
            <div><dt>Blobs reported</dt><dd>{status.counts.blobs.toLocaleString()}</dd></div>
            <div><dt>Admission usage records reported</dt><dd>{status.counts.admissionUsageRecords.toLocaleString()}</dd></div>
            <div><dt>Event capacity claimed</dt><dd>{status.capacity.maxEvents.toLocaleString()}</dd></div>
            <div><dt>Blob byte limit claimed</dt><dd>{status.capacity.maxBlobBytes.toLocaleString()}</dd></div>
            <div><dt>Total data capacity claimed</dt><dd>{status.capacity.maxTotalDataBytes.toLocaleString()}</dd></div>
            <div><dt>Connection capacity claimed</dt><dd>{status.capacity.maxConnections.toLocaleString()}</dd></div>
          </dl>
          <ul>
            {status.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}
          </ul>
        </details>
      ) : null}

      {admission ? (
        <details class="provider-status-claim__details" data-current={admissionCurrent}>
          <summary>{admissionCurrent ? "Review checked admission metadata" : "Review saved admission metadata"}</summary>
          <p>
            Only public, redacted credential metadata appears here. The bearer secret remains in
            the selected local file and never enters this interface.
          </p>
          <dl>
            <div><dt>AdmissionId</dt><dd><code>{admission.admissionId}</code></dd></div>
            <div><dt>ProviderId</dt><dd><code>{admission.providerId}</code></dd></div>
            <div><dt>IdentityId</dt><dd><code>{admission.identityId}</code></dd></div>
            <div><dt>Valid from</dt><dd>{providerTimestampLabel(admission.notBeforeMs)}</dd></div>
            <div><dt>Expires</dt><dd>{providerTimestampLabel(admission.expiresAtMs)}</dd></div>
            <div><dt>Checked on this device</dt><dd>{providerTimestampLabel(admission.checkedAtMs)}</dd></div>
            <div><dt>Allowed routes</dt><dd>{admission.allowedRoutes.join(" · ")}</dd></div>
            <div><dt>Request window</dt><dd>{admission.quota.maxRequestsPerWindow.toLocaleString()} per {admission.quota.windowSeconds.toLocaleString()} seconds</dd></div>
            <div><dt>Write allowance</dt><dd>{admission.quota.maxEvents.toLocaleString()} events · {admission.quota.maxBlobs.toLocaleString()} blobs · {admission.quota.maxWriteBytes.toLocaleString()} bytes</dd></div>
            <div><dt>Provider-local statement</dt><dd>{admission.statement}</dd></div>
          </dl>
        </details>
      ) : null}

      <small class="provider-status-claim__boundary">
        A valid signature attributes these service claims. It does not prove their truth,
        independence, retention, durability, or future availability.
      </small>
    </section>
  );
}
