import type { ProviderBindingSnapshot, ProviderStatusSnapshot, StatusTone } from "./types";

export interface ProviderStatusPresentation {
  label: string;
  detail: string;
  tone: StatusTone;
  fresh: boolean;
  permitsSubmission: boolean;
}

function verifiedCurrentStatus(
  binding: ProviderBindingSnapshot,
  nowMs: number,
): ProviderStatusSnapshot | null {
  const status = binding.status;
  if (
    !binding.statusCheckedNow ||
    !status ||
    !Number.isSafeInteger(nowMs) ||
    !Number.isSafeInteger(status.observedAtMs) ||
    !Number.isSafeInteger(status.expiresAtMs) ||
    status.providerId !== binding.providerId ||
    status.expiresAtMs <= nowMs
  ) {
    return null;
  }
  return status;
}

export function providerStatusPresentation(
  binding: ProviderBindingSnapshot,
  nowMs: number = Date.now(),
): ProviderStatusPresentation {
  const status = verifiedCurrentStatus(binding, nowMs);
  if (!status) {
    const expired =
      binding.statusCheckedNow &&
      binding.status !== undefined &&
      Number.isSafeInteger(binding.status.expiresAtMs) &&
      binding.status.expiresAtMs <= nowMs;
    return {
      label: expired ? "Signed status expired" : "No fresh signed status",
      detail: expired
        ? "No current readiness claim is accepted. Refresh the named provider before a write."
        : "No current readiness or write claim is accepted from this device.",
      tone: expired ? "warning" : "neutral",
      fresh: false,
      permitsSubmission: false,
    };
  }

  if (status.mode === "normal" && status.ready && status.acceptingWrites) {
    return {
      label: "Signed claim · accepting writes",
      detail:
        "The named provider signed this short-lived service statement. It is attribution, not independent monitoring or a future availability promise.",
      tone: "positive",
      fresh: true,
      permitsSubmission: status.admissionRequired,
    };
  }

  if (status.mode === "read_only" && !status.acceptingWrites) {
    return {
      label: "Signed claim · read-only",
      detail:
        "The named provider says new writes are paused. Exact reads and exit remain separate observations.",
      tone: "warning",
      fresh: true,
      permitsSubmission: false,
    };
  }

  if (status.mode === "draining" && !status.ready && !status.acceptingWrites) {
    return {
      label: "Signed claim · draining",
      detail:
        "The named provider says it is winding down readiness and writes. This does not affect local identity or authored bytes.",
      tone: "warning",
      fresh: true,
      permitsSubmission: false,
    };
  }

  return {
    label: "Provider status is inconsistent",
    detail: "This client will not infer readiness or permit a write from contradictory fields.",
    tone: "danger",
    fresh: false,
    permitsSubmission: false,
  };
}

export function providerStatusExpiresAtMs(binding: ProviderBindingSnapshot): number | null {
  const value = binding.status?.expiresAtMs;
  return Number.isSafeInteger(value) ? value ?? null : null;
}

export function providerTimestampLabel(value: number): string {
  if (!Number.isSafeInteger(value)) return "Invalid provider time claim";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return `${value} ms`;
  return `${date.toLocaleString()} · ${value} ms`;
}

export function providerAdmissionIsCurrent(
  binding: ProviderBindingSnapshot,
  nowMs: number = Date.now(),
): boolean {
  const admission = binding.admission;
  return Boolean(
    binding.admissionCheckedNow &&
      admission &&
      admission.providerId === binding.providerId &&
      Number.isSafeInteger(admission.notBeforeMs) &&
      Number.isSafeInteger(admission.expiresAtMs) &&
      admission.notBeforeMs <= nowMs &&
      nowMs < admission.expiresAtMs &&
      admission.allowedRoutes.includes("event.submit"),
  );
}

export function providerAdmissionLabel(
  binding: ProviderBindingSnapshot,
  nowMs: number = Date.now(),
): string {
  const status = verifiedCurrentStatus(binding, nowMs);
  if (!status) return "Admission requirement not currently established";
  if (!status.admissionRequired) return "Open writes claimed · submission disabled";
  if (providerAdmissionIsCurrent(binding, nowMs)) return "Admission checked for this request";
  return "Provider-local admission required for writes";
}
