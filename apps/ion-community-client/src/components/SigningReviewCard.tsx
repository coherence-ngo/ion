import { CheckCircle2, FileCheck2, ShieldAlert } from "lucide-preact";
import { useEffect, useId, useRef } from "preact/hooks";
import {
  assessSigningReview,
  type ExpectedSigningImpact,
} from "../domain/clientOperations";
import type { SigningReview } from "../domain/types";
import { StatusBadge } from "./StatusBadge";

export interface HumanReviewField {
  label: string;
  value: string;
}

interface SigningReviewCardProps {
  review: SigningReview;
  fields: HumanReviewField[];
  warning: string;
  confirmed: boolean;
  applying: boolean;
  onConfirmed: (confirmed: boolean) => void;
  onApply: () => void;
  onCancel: () => void;
  expectedImpact: ExpectedSigningImpact;
  expectedKind: string;
  reviewTitle: string;
  confirmationNote: string;
  applyLabel: string;
  applyingLabel: string;
  cancelLabel: string;
}

export function SigningReviewCard({
  review,
  fields,
  warning,
  confirmed,
  applying,
  onConfirmed,
  onApply,
  onCancel,
  expectedImpact,
  expectedKind,
  reviewTitle,
  confirmationNote,
  applyLabel,
  applyingLabel,
  cancelLabel,
}: SigningReviewCardProps) {
  const id = useId();
  const headingId = `${id}-title`;
  const warningId = `${id}-warning`;
  const issueId = `${id}-issue`;
  const confirmationNoteId = `${id}-confirmation-note`;
  const reviewRegion = useRef<HTMLElement | null>(null);
  const assessment = assessSigningReview(review, expectedImpact, expectedKind);
  const confirmationBlocked = assessment.issue !== null;

  useEffect(() => {
    reviewRegion.current?.focus();
  }, [review.summaryId]);

  return (
    <section
      ref={reviewRegion}
      class="signing-review"
      data-impact={assessment.classification}
      aria-labelledby={headingId}
      aria-describedby={`${warningId}${confirmationBlocked ? ` ${issueId}` : ""}`}
      tabIndex={-1}
    >
      <div class="signing-review__heading">
        <span class="review-icon"><FileCheck2 size={23} aria-hidden="true" /></span>
        <div>
          <span class="eyebrow">
            {assessment.classification === "high_impact"
              ? "High-impact exact review"
              : assessment.classification === "ordinary"
                ? "Ordinary exact review"
                : "Unsupported exact review"}
          </span>
          <h2 id={headingId}>{reviewTitle}</h2>
        </div>
        <StatusBadge tone={confirmationBlocked ? "danger" : assessment.classification === "high_impact" ? "warning" : "informational"}>
          {assessment.label}
        </StatusBadge>
      </div>

      <p id={warningId} class="signing-review__warning">{warning}</p>
      {assessment.issue ? <p id={issueId} class="field-error" role="alert">{assessment.issue}</p> : null}
      <dl class="review-fields">
        {fields.map((field) => (
          <div key={field.label}>
            <dt>{field.label}</dt>
            <dd>{field.value || "None"}</dd>
          </div>
        ))}
        <div><dt>Record type</dt><dd><code>{review.kind}</code></dd></div>
        <div>
          <dt>Time given by the author</dt>
          <dd>{new Date(review.authoredAtMs).toLocaleString()} · <code>{review.authoredAtMs} ms</code></dd>
        </div>
      </dl>

      <div class="summary-id-block">
        <div><ShieldAlert size={18} aria-hidden="true" /><strong>SummaryId</strong></div>
        <code>{review.summaryId}</code>
        <small>This exact identifier is the only confirmation sent back to the native boundary.</small>
      </div>

      <details class="exact-review-details">
        <summary>Verify the exact bytes and digests</summary>
        <p>The signature is made over the complete Sig_structure below—not over the prose summary.</p>
        <dl>
          <div><dt>Payload SHA-256</dt><dd><code>{review.payloadSha256}</code></dd></div>
          <div><dt>Payload bytes · hex</dt><dd><code>{review.payloadHex}</code></dd></div>
          <div><dt>Sig_structure SHA-256</dt><dd><code>{review.signatureStructureSha256}</code></dd></div>
          <div><dt>Sig_structure bytes · hex</dt><dd><code>{review.signatureStructureHex}</code></dd></div>
        </dl>
      </details>

      <label class="review-confirmation">
        <input
          type="checkbox"
          checked={confirmationBlocked ? false : confirmed}
          disabled={confirmationBlocked || applying}
          aria-describedby={confirmationNoteId}
          onChange={(event) => onConfirmed(event.currentTarget.checked)}
        />
        <span>
          <strong>I reviewed this exact SummaryId and the human-readable changes above.</strong>
          <small id={confirmationNoteId}>{confirmationNote}</small>
        </span>
      </label>

      <div class="review-actions">
        <button type="button" class="primary-button" disabled={!confirmed || applying || confirmationBlocked} onClick={onApply}>
          <CheckCircle2 size={17} aria-hidden="true" />
          {applying ? applyingLabel : applyLabel}
        </button>
        <button type="button" class="secondary-button" disabled={applying} onClick={onCancel}>{cancelLabel}</button>
      </div>
    </section>
  );
}
