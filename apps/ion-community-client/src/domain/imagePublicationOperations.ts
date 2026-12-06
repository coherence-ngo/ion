import type { BlobDeliveryState, StatusTone } from "./types";

export const MAX_IMAGE_ALT_TEXT_BYTES = 2_048;

const encoder = new TextEncoder();

export function imageAltTextByteCount(altText: string): number {
  return encoder.encode(altText).byteLength;
}

export function imageAltTextIssue(altText: string): string | null {
  if (altText.trim().length === 0) {
    return "Describe the image's useful meaning or context.";
  }
  if (imageAltTextByteCount(altText) > MAX_IMAGE_ALT_TEXT_BYTES) {
    return "Image description exceeds the 2,048-byte protocol bound.";
  }
  return null;
}

export function formatImageByteLength(byteLength: number): string {
  if (!Number.isSafeInteger(byteLength) || byteLength < 0) return "Invalid byte count";
  if (byteLength < 1_024) return `${byteLength.toLocaleString()} bytes`;
  if (byteLength < 1_048_576) return `${(byteLength / 1_024).toFixed(1)} KiB`;
  return `${(byteLength / 1_048_576).toFixed(2)} MiB`;
}

export interface ImageDeliveryPresentation {
  label: string;
  detail: string;
  tone: StatusTone;
  action: "submit" | "reconcile" | "none";
}

export function blobDeliveryPresentation(
  state: BlobDeliveryState | string,
  retryable: boolean,
  operatorLabel: string,
  attemptCount: number = 0,
): ImageDeliveryPresentation {
  if (!Number.isSafeInteger(attemptCount) || attemptCount < 0) {
    return {
      label: "Invalid blob-delivery attempt count",
      detail: "This client will not infer a write or reconciliation from an invalid counter.",
      tone: "danger",
      action: "none",
    };
  }
  switch (state) {
    case "provider_selected_not_submitted":
      if (attemptCount > 0) {
        return {
          label: "Prior blob attempt · reconciliation required",
          detail: `Reconcile ${operatorLabel}'s exact blob evidence before another write attempt.`,
          tone: "warning",
          action: "reconcile",
        };
      }
      return {
        label: "Exact image blob ready locally",
        detail: `${operatorLabel} is selected; no blob submission result exists.`,
        tone: "warning",
        action: "submit",
      };
    case "submission_in_flight":
      return {
        label: "Submitting exact image blob…",
        detail: `Waiting for an endpoint result from ${operatorLabel}.`,
        tone: "informational",
        action: "none",
      };
    case "put_response_observed":
      return {
        label: "Unsigned blob PUT response observed",
        detail: `${operatorLabel}'s endpoint returned JSON, but no ProviderId signature or retrieval proof exists.`,
        tone: "warning",
        action: "reconcile",
      };
    case "submission_outcome_unknown":
      return {
        label: "Blob submission result unknown",
        detail: `${operatorLabel} may or may not hold the exact blob. Reconcile before another attempt.`,
        tone: "warning",
        action: "reconcile",
      };
    case "endpoint_response_refused":
      return {
        label: "Unsigned blob endpoint refusal response",
        detail: retryable
          ? `The endpoint selected from ${operatorLabel}'s signed manifest returned a retryable refusal response; it is not a ProviderId-signed refusal, and another exact-byte attempt is permitted only after exact reconciliation and fresh write evidence.`
          : `The endpoint selected from ${operatorLabel}'s signed manifest returned a refusal response that does not permit retry from this binding; it is not a ProviderId-signed refusal.`,
        tone: "danger",
        // Every refusal is reconciled before another write is considered.
        // A refusal remains unsigned transport output, even when retryable.
        action: "reconcile",
      };
    case "exact_retrieval_verified":
      return {
        label: "Exact endpoint blob bytes observed",
        detail: `A fresh unsigned read from ${operatorLabel}'s selected endpoint returned bytes that rederive the exact blob digest. It does not attribute custody or service identity to the ProviderId.`,
        tone: "positive",
        action: "none",
      };
    case "provider_retrieval_mismatch":
      return {
        label: "Endpoint image bytes mismatch",
        detail: `Preserve the local bytes and unsigned endpoint observation for ${operatorLabel}; do not present the mismatch as a ProviderId-attributed act or exact retrieval.`,
        tone: "danger",
        action: "none",
      };
    default:
      return {
        label: "Unsupported blob-delivery state",
        detail: "This client will not infer an action from an unknown blob state.",
        tone: "danger",
        action: "none",
      };
  }
}
