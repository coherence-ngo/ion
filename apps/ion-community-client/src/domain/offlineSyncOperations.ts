import type {
  OfflineSyncSnapshot,
  OfflineSyncState,
  ProviderDeliverySnapshot,
  StatusTone,
} from "./types";

export type OfflineSyncAction = "arm" | "pause" | "none";

export interface OfflineSyncPresentation {
  label: string;
  detail: string;
  tone: StatusTone;
  action: OfflineSyncAction;
}

const STATES: Record<OfflineSyncState, Omit<OfflineSyncPresentation, "action">> = {
  disarmed: {
    label: "Offline synchronisation paused",
    detail: "Choose one reviewed provider target to arm this app-lifetime helper.",
    tone: "neutral",
  },
  armed_idle: {
    label: "Armed · waiting for eligible work",
    detail: "The selected exact event is being watched; no write is in flight.",
    tone: "informational",
  },
  waiting_for_connectivity: {
    label: "Waiting for provider connectivity",
    detail: "No attributable endpoint result was accepted. Local exact bytes remain unchanged.",
    tone: "warning",
  },
  waiting_backoff: {
    label: "Waiting before a bounded retry",
    detail: "The runner will reconcile exact evidence before any further write attempt.",
    tone: "warning",
  },
  reconciling_exact_evidence: {
    label: "Reconciling exact provider evidence",
    detail: "A read-only check is distinguishing endpoint bytes, signed receipt evidence and unknown outcome.",
    tone: "informational",
  },
  submitting_exact_bytes: {
    label: "Submitting exact bytes",
    detail: "One bounded write attempt is in flight for the selected provider target.",
    tone: "informational",
  },
  blocked_delivery_lock: {
    label: "Paused by local delivery lock",
    detail: "Another custody operation owns the delivery journal. No automatic write will bypass it.",
    tone: "warning",
  },
  blocked_refusal: {
    label: "Stopped after unsigned endpoint refusal",
    detail: "The HTTP refusal is not ProviderId-signed. Reconcile and review it before choosing another attempt.",
    tone: "danger",
  },
  blocked_unsupported: {
    label: "Stopped on unsupported evidence",
    detail: "The runner cannot infer a safe next operation from this provider-delivery state.",
    tone: "danger",
  },
  blocked_admission_expired: {
    label: "Stopped · provider admission expired or invalid",
    detail: "A fresh provider-local admission must be explicitly reviewed before another write can be armed.",
    tone: "warning",
  },
  retry_budget_exhausted: {
    label: "Stopped · session write budget exhausted",
    detail: "Eight app-lifetime write attempts is the hard limit. Review the preserved evidence manually.",
    tone: "danger",
  },
  conflict_observed: {
    label: "Conflict within supplied provider evidence",
    detail: "The latest bounded worker observation found a conflict. No automatic loop follows it; provider omissions remain unknown.",
    tone: "danger",
  },
  exact_retrieval_verified: {
    label: "Exact retrieval verified",
    detail: "The latest bounded worker observation paired a signed receipt with exact unsigned endpoint bytes. Interface polling does not re-check the provider.",
    tone: "positive",
  },
};

const ARMABLE_EVENT_STATES = new Set<string>([
  "queued_provider_selected",
  "submission_in_flight",
  "submission_outcome_unknown",
  "endpoint_response_refused",
  "receipt_verified_retrieval_pending",
]);

const ARMABLE_BLOB_STATES = new Set<string>([
  "provider_selected_not_submitted",
  "submission_in_flight",
  "submission_outcome_unknown",
  "endpoint_response_refused",
  "put_response_observed",
  "exact_retrieval_verified",
]);

export function offlineSyncPresentation(
  state: OfflineSyncState | string,
  armed: boolean,
): OfflineSyncPresentation {
  if (!Object.prototype.hasOwnProperty.call(STATES, state)) {
    return {
      label: "Unsupported offline synchronisation state",
      detail: "This client will not infer an action from an unknown runtime state.",
      tone: "danger",
      action: "none",
    };
  }

  const knownState = state as OfflineSyncState;
  const contradictory = (knownState === "disarmed") === armed;
  if (contradictory) {
    return {
      label: "Contradictory offline synchronisation state",
      detail: "The native snapshot was not accepted for an action. Pause or reopen this view before continuing.",
      tone: "danger",
      action: "none",
    };
  }

  return {
    ...STATES[knownState],
    action: knownState === "disarmed" ? "arm" : "pause",
  };
}

export function offlineSyncTargetsDelivery(
  snapshot: OfflineSyncSnapshot | null,
  delivery: ProviderDeliverySnapshot,
): boolean {
  const target = snapshot?.target;
  return Boolean(
    target &&
      target.identityId === delivery.identityId &&
      target.targetEventId === delivery.targetEventId &&
      target.providerId === delivery.binding.providerId &&
      target.manifestId === delivery.binding.manifestId,
  );
}

export function deliverySupportsOfflineSyncArm(delivery: ProviderDeliverySnapshot): boolean {
  const target = delivery.events.find((event) => event.eventId === delivery.targetEventId);
  if (!target || !ARMABLE_EVENT_STATES.has(target.state)) return false;
  if (delivery.blob && !ARMABLE_BLOB_STATES.has(delivery.blob.state)) return false;
  const projection = delivery.providerProjection;
  if (
    projection?.publicationState === "conflicting" ||
    projection?.diagnostics?.includes("conflicting") ||
    (projection?.evidence?.conflictEventIds?.length ?? 0) > 0
  ) {
    return false;
  }
  return true;
}

export function canArmOfflineSyncTarget(
  snapshot: OfflineSyncSnapshot | null,
  delivery: ProviderDeliverySnapshot,
): boolean {
  return Boolean(
    snapshot?.state === "disarmed" &&
      !snapshot.armed &&
      deliverySupportsOfflineSyncArm(delivery),
  );
}

export function offlineSyncTimestamp(value: number): { label: string; dateTime?: string } {
  if (!Number.isSafeInteger(value)) return { label: "Invalid runtime time" };
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return { label: `${value} ms` };
  return { label: `${date.toLocaleString()} · ${value} ms`, dateTime: date.toISOString() };
}
