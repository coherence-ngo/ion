import { ShieldAlert, Smartphone } from "lucide-preact";
import { useState } from "preact/hooks";
import type { DiagnosticKey, RecoveredIdentitySnapshot, RouteId, StatusTone } from "../domain/types";
import { hasNativeBridge } from "../bridge/ionBridge";
import { DeviceRevocationFlow } from "../components/DeviceRevocationFlow";
import { Notice } from "../components/Notice";
import { StatusBadge } from "../components/StatusBadge";
import { canPrepareDeviceRevocation, isDeviceActive } from "../domain/clientOperations";
import { ViewHeader } from "./ViewHeader";

interface DevicesViewProps {
  identity: RecoveredIdentitySnapshot | null;
  onIdentityChange: (identity: RecoveredIdentitySnapshot) => void;
  onNavigate: (route: RouteId) => void;
}

function deviceStatus(state: DiagnosticKey): { label: string; tone: StatusTone } {
  switch (state) {
    case "authoritative_within_scope": return { label: "Authoritative within scope", tone: "positive" };
    case "valid_non_authoritative": return { label: "Valid, not authoritative", tone: "informational" };
    case "conflicting": return { label: "Conflicting", tone: "warning" };
    case "unsupported": return { label: "Unsupported", tone: "violet" };
    case "invalid": return { label: "Invalid", tone: "danger" };
    case "unobserved": return { label: "Unobserved", tone: "informational" };
    case "unverified": return { label: "Unverified", tone: "neutral" };
  }
}

export function DevicesView({ identity, onIdentityChange, onNavigate }: DevicesViewProps) {
  const [revocationTarget, setRevocationTarget] = useState<string | null>(null);
  const native = hasNativeBridge();
  const activeDeviceCount = identity?.devices.filter(isDeviceActive).length ?? 0;

  return (
    <div class="view-stack">
      <ViewHeader
        title="Devices"
        description="Each linked device has its own key. Choose a device to see its permissions."
        aside={identity ? (
          <StatusBadge tone={identity.root_secret_present_on_this_installation ? "warning" : "informational"}>
            {identity.root_secret_present_on_this_installation ? "Root custody local" : "Device-only custody"}
          </StatusBadge>
        ) : <StatusBadge tone="neutral">No device state loaded</StatusBadge>}
      />

      {identity ? (
        <section class="device-list" aria-label="Reconstructed devices">
          {identity.devices.map((device, index) => {
            const status = deviceStatus(device.state);
            const active = isDeviceActive(device);
            const selected = revocationTarget === device.delegation_event_id;
            const canRevoke = canPrepareDeviceRevocation(identity, device);
            const finalActiveDevice =
              identity.root_secret_present_on_this_installation && activeDeviceCount <= 1 && active;
            return (
              <article class="device-record" key={device.delegation_event_id}>
                <div class="device-record__heading">
                  <div class="device-record__title">
                    <span class="empty-state__icon"><Smartphone size={23} strokeWidth={1.5} aria-hidden="true" /></span>
                    <div><small>Device {index + 1} of {identity.devices.length}</small><h2>{device.secret_present_on_this_installation ? "Key on this device" : "Public key only"}</h2></div>
                  </div>
                  <div class="device-state-strip" aria-label="Device state">
                    <StatusBadge tone={device.revoked ? "danger" : active ? "positive" : status.tone}>
                      {device.revoked ? "Revoked" : active ? "Active" : status.label}
                    </StatusBadge>
                    <StatusBadge tone={device.secret_present_on_this_installation ? "informational" : "neutral"}>
                      {device.secret_present_on_this_installation ? "Local secret" : "Remote evidence"}
                    </StatusBadge>
                    {device.secret_present_on_this_installation && identity.root_secret_present_on_this_installation ? (
                      <StatusBadge tone="warning">Root also local</StatusBadge>
                    ) : null}
                  </div>
                </div>
                <dl class="device-fields">
                  <div><dt>KeyId</dt><dd><code>{device.key_id}</code></dd></div>
                  <div><dt>Delegation EventId</dt><dd><code>{device.delegation_event_id}</code></dd></div>
                  <div><dt>Scope</dt><dd>{device.scope ?? "Unscoped delegation"}</dd></div>
                  <div><dt>Observed signer heads</dt><dd>{device.observed_heads.length}</dd></div>
                  <div><dt>Root custody on this installation</dt><dd>{identity.root_secret_present_on_this_installation ? "Present" : "Absent"}</dd></div>
                  <div><dt>Ordinary revocation</dt><dd>{device.revoked ? "Already applied" : canRevoke && native ? "Exact review available" : "Unavailable from this loaded state"}</dd></div>
                </dl>
                <p class="device-permissions">Permitted kinds: {device.permitted_event_kinds.join(", ") || "none"}</p>
                {selected ? (
                  <DeviceRevocationFlow
                    identity={identity}
                    device={device}
                    onApplied={(next) => {
                      setRevocationTarget(null);
                      onIdentityChange(next);
                    }}
                    onCancel={() => setRevocationTarget(null)}
                  />
                ) : (
                  <div class="device-record__actions">
                    {canRevoke && native ? (
                      <button
                        class="danger-button"
                        aria-label={`Review ordinary revocation of device ${index + 1}`}
                        onClick={() => setRevocationTarget(device.delegation_event_id)}
                      >
                        <ShieldAlert size={16} aria-hidden="true" />
                        Review ordinary revocation
                      </button>
                    ) : null}
                    {!device.revoked && !canRevoke && finalActiveDevice ? (
                      <button class="secondary-button" onClick={() => onNavigate("link")}>
                        Pair a replacement device
                      </button>
                    ) : null}
                    {!device.revoked && !canRevoke ? (
                      <small>
                        {!identity.root_secret_present_on_this_installation
                          ? "Open a settled root-bearing vault before revoking."
                          : finalActiveDevice
                            ? "The final active device cannot be ordinarily revoked. Pair a replacement first."
                            : "This target is not currently authoritative and active."}
                      </small>
                    ) : null}
                  </div>
                )}
              </article>
            );
          })}
        </section>
      ) : (
        <section class="empty-state compact" aria-labelledby="device-empty-title">
          <span class="empty-state__icon"><Smartphone size={29} strokeWidth={1.5} aria-hidden="true" /></span>
          <h2 id="device-empty-title">No devices to show</h2>
          <p>Open your saved identity to see its devices.</p>
          <div class="recovery-actions">
            <button class="primary-button" onClick={() => onNavigate("recovery")}>Open saved identity</button>
            <button class="secondary-button" onClick={() => onNavigate("link")}>Link a device</button>
          </div>
        </section>
      )}

      <Notice title="Revocation preserves history" tone="warning">
        Revoking a delegation stops it from remaining active under reconstructed state. It does not
        erase the device secret from other copies, undo earlier signatures, retract earlier events,
        or prove deletion on a lost installation.
      </Notice>
    </div>
  );
}
