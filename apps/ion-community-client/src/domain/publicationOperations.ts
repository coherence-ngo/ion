import type {
  LocalAuthorshipQueueEntry,
  ProviderDeliveryEvent,
  ProviderDeliverySnapshot,
  ProviderDeliveryState,
  StatusTone,
} from "./types";

export const MAX_PUBLIC_TEXT_BYTES = 16_384;

const encoder = new TextEncoder();

export function publicTextByteCount(text: string): number {
  return encoder.encode(text).byteLength;
}

export function publicTextIssue(text: string): string | null {
  const bytes = publicTextByteCount(text);
  if (bytes === 0) return "Write at least one UTF-8 byte.";
  if (bytes > MAX_PUBLIC_TEXT_BYTES) {
    return "Public text exceeds the 16,384-byte protocol bound.";
  }
  return null;
}

export function localQueueStateLabel(state: LocalAuthorshipQueueEntry["state"]): string {
  switch (state) {
    case "queued_provider_unselected":
      return "Queued locally · provider unselected";
  }
}

export type ProviderDeliveryAction = "submit" | "reconcile" | "none";

export interface ProviderDeliveryPresentation {
  label: string;
  detail: string;
  tone: StatusTone;
  action: ProviderDeliveryAction;
}

export function providerEndpointIssue(value: string): string | null {
  const literalLoopback = value.match(/^http:\/\/(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})$/);
  const port = literalLoopback ? Number(literalLoopback[1]) : 0;
  if (!literalLoopback || port > 65_535) {
    return "Use http://127.0.0.1:PORT or http://[::1]:PORT with no path, query, or credentials.";
  }
  let endpoint: URL;
  try {
    endpoint = new URL(value);
  } catch {
    return "Enter a complete loopback provider origin.";
  }
  if (
    endpoint.protocol !== "http:" ||
    !["127.0.0.1", "[::1]"].includes(endpoint.hostname) ||
    endpoint.username.length > 0 ||
    endpoint.password.length > 0 ||
    endpoint.pathname !== "/" ||
    endpoint.search.length > 0 ||
    endpoint.hash.length > 0
  ) {
    return "Use http://127.0.0.1:PORT or http://[::1]:PORT with no path, query, or credentials.";
  }
  return null;
}

export function providerDeliveryPresentation(
  state: ProviderDeliveryState | string,
  retryable: boolean,
  operatorLabel: string,
  attemptCount: number = 0,
): ProviderDeliveryPresentation {
  if (!Number.isSafeInteger(attemptCount) || attemptCount < 0) {
    return {
      label: "Invalid provider-delivery attempt count",
      detail: "This client will not infer a write or reconciliation from an invalid counter.",
      tone: "danger",
      action: "none",
    };
  }
  switch (state) {
    case "queued_provider_selected":
      if (attemptCount > 0) {
        return {
          label: "Prior event attempt · reconciliation required",
          detail: `Reconcile ${operatorLabel}'s exact event and receipt evidence before another write attempt.`,
          tone: "warning",
          action: "reconcile",
        };
      }
      return {
        label: "Provider selected · exact event still local",
        detail: `Ready to attempt submission to ${operatorLabel}.`,
        tone: "informational",
        action: "submit",
      };
    case "submission_in_flight":
      return {
        label: "Submitting exact bytes…",
        detail: `Waiting for an attributable result from ${operatorLabel}.`,
        tone: "informational",
        action: "none",
      };
    case "submission_outcome_unknown":
      return {
        label: "Submission result unknown",
        detail: `${operatorLabel} may or may not have stored the exact event. Reconcile before another attempt.`,
        tone: "warning",
        action: "reconcile",
      };
    case "endpoint_response_refused":
      return {
        label: "Unsigned endpoint refusal response",
        detail: retryable
          ? `The endpoint selected from ${operatorLabel}'s signed manifest returned a retryable HTTP response. It is not a ProviderId-signed refusal; another exact-byte attempt is permitted only after exact reconciliation and fresh write evidence.`
          : `The endpoint selected from ${operatorLabel}'s signed manifest returned an HTTP response that does not permit retry from this binding. It is not a ProviderId-signed refusal.`,
        tone: "danger",
        action: "reconcile",
      };
    case "receipt_verified_retrieval_pending":
      return {
        label: `Verified observation receipt from ${operatorLabel}`,
        detail: "The named provider acknowledged the exact EventId; fresh retrieval remains unverified.",
        tone: "warning",
        action: "reconcile",
      };
    case "exact_retrieval_verified":
      return {
        label: "Signed receipt · exact endpoint bytes",
        detail: `${operatorLabel}'s ProviderId-signed receipt verifies the EventId observation. A separate fresh unsigned GET returned bytes that rederive it; the GET alone does not attribute custody or service identity.`,
        tone: "positive",
        action: "none",
      };
    case "provider_retrieval_mismatch":
      return {
        label: "Endpoint event bytes mismatch",
        detail: `Preserve the local bytes and endpoint observation for ${operatorLabel}. This mismatch is not itself ProviderId-signed and must not be presented as an attributed provider act.`,
        tone: "danger",
        action: "none",
      };
    default:
      return {
        label: "Unsupported provider-delivery state",
        detail: "This client will not infer an action from an unknown state.",
        tone: "violet",
        action: "none",
      };
  }
}

export function targetDeliveryEvent(
  delivery: ProviderDeliverySnapshot,
): ProviderDeliveryEvent | null {
  return delivery.events.find((event) => event.eventId === delivery.targetEventId) ?? null;
}

export function providerNegotiationLabel(checkedNow: boolean): string {
  return checkedNow
    ? "Manifest signature and protocol negotiation checked in this session"
    : "Saved signed manifest reopened · negotiation was not checked in this session";
}
