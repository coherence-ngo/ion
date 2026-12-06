import { useState } from "preact/hooks";
import type { DiagnosticKey, RecoveredIdentitySnapshot, StatusTone } from "../domain/types";
import { hasNativeBridge } from "../bridge/ionBridge";
import { IdentityCreationFlow } from "../components/IdentityCreationFlow";
import { Notice } from "../components/Notice";
import { ProfileUpdateFlow } from "../components/ProfileUpdateFlow";
import { StatusBadge } from "../components/StatusBadge";
import { ViewHeader } from "./ViewHeader";

interface IdentityViewProps {
  onOpenRecovery: () => void;
  identity: RecoveredIdentitySnapshot | null;
  onIdentityChange: (identity: RecoveredIdentitySnapshot) => void;
}

function statusPresentation(state: DiagnosticKey): { label: string; tone: StatusTone } {
  switch (state) {
    case "authoritative_within_scope":
      return { label: "Authoritative within scope", tone: "positive" };
    case "valid_non_authoritative":
      return { label: "Valid, not authoritative", tone: "informational" };
    case "conflicting":
      return { label: "Conflicting", tone: "warning" };
    case "unsupported":
      return { label: "Unsupported", tone: "violet" };
    case "invalid":
      return { label: "Invalid", tone: "danger" };
    case "unobserved":
      return { label: "Unobserved", tone: "informational" };
    case "unverified":
      return { label: "Unverified", tone: "neutral" };
  }
}

export function IdentityView({ identity, onIdentityChange, onOpenRecovery }: IdentityViewProps) {
  const [appliedOperation, setAppliedOperation] = useState<"identity" | "profile" | null>(null);
  const native = hasNativeBridge();

  if (identity) {
    const reconstruction = statusPresentation(identity.reconstruction_state);
    const profile = statusPresentation(identity.profile.state);
    return (
      <div class="view-stack">
        <ViewHeader
          title={identity.profile.display_name ?? "Your identity"}
          description="Opened from the keys and records on this device."
          aside={<StatusBadge tone={reconstruction.tone}>{reconstruction.label}</StatusBadge>}
        />

        {appliedOperation ? (
          <Notice title={appliedOperation === "identity" ? "Identity created" : "Profile updated"}>
            The exact confirmed SummaryId was applied to local custody and the returned secret-free snapshot is now shown below. No provider was contacted.
          </Notice>
        ) : null}

        <section class="identity-card" aria-labelledby="identity-record-title">
          <div class="identity-card__heading">
            <div>
              <span class="eyebrow">Exact identity identifier</span>
              <h2 id="identity-record-title">Identity ID</h2>
            </div>
            <StatusBadge tone={profile.tone}>Profile · {profile.label}</StatusBadge>
          </div>
          <code class="exact-value">{identity.identity_id}</code>
          {identity.profile.biography ? <p>{identity.profile.biography}</p> : null}
          <dl class="identity-facts">
            <div><dt>Admitted events</dt><dd>{identity.evidence_event_count}</dd></div>
            <div><dt>Devices</dt><dd>{identity.devices.length}</dd></div>
            <div><dt>Provider checks</dt><dd>None</dd></div>
            <div><dt>Local custody</dt><dd>{identity.root_secret_present_on_this_installation ? "Root-bearing vault" : "Device secret only"}</dd></div>
          </dl>
        </section>

        {identity.operation_limitations.length > 0 ? (
          <Notice title="What could be recovered" tone="warning">
            {identity.operation_limitations.join(" · ")}
          </Notice>
        ) : null}

        <ProfileUpdateFlow
          identity={identity}
          onApplied={(nextIdentity) => {
            setAppliedOperation("profile");
            onIdentityChange(nextIdentity);
          }}
        />

        <Notice title="Custody boundary">
          This view received only a secret-free snapshot. The credential, decrypted vault, root
          seed, and device seeds remained inside the Rust recovery command and were dropped after
          reconstruction.
        </Notice>
      </div>
    );
  }

  return (
    <div class="view-stack">
      <ViewHeader
        title="Your identity"
        description="Your device holds your keys. You choose where to share your records."
        aside={
          <StatusBadge tone={native ? "neutral" : "warning"}>
            {native ? "No identity loaded" : "Native app required"}
          </StatusBadge>
        }
      />

      <IdentityCreationFlow
        onApplied={(nextIdentity) => {
          setAppliedOperation("identity");
          onIdentityChange(nextIdentity);
        }}
      />
      {native && <button type="button" class="secondary-button" onClick={onOpenRecovery}>Open an existing identity</button>}
    </div>
  );
}
