import type {
  ModerationAction,
  ModerationInspectionSnapshot,
  ModerationOperationLimitation,
  ModerationSubjectStatus,
  StatusTone,
} from "./types";

export const MODERATION_PROFILE_BOUNDARY =
  "Proposed and unratified. This local inspection passes no Gate and selects no current action.";

export interface ModerationActionPresentation {
  label: string;
  tone: StatusTone;
}

export interface ModerationStatusPresentation {
  label: string;
  detail: string;
  tone: StatusTone;
}

export interface ModerationTargetSummary {
  targetEvent: string;
  attestationEventIds: string[];
  decisionEventIds: string[];
  actions: ModerationAction[];
  competingActions: boolean;
}

export async function replaceModerationInspection(
  inspect: () => Promise<ModerationInspectionSnapshot | null>,
  replace: (inspection: ModerationInspectionSnapshot | null) => void,
): Promise<ModerationInspectionSnapshot | null> {
  replace(null);
  const inspection = await inspect();
  replace(inspection);
  return inspection;
}

export function moderationActionPresentation(
  action: ModerationAction,
): ModerationActionPresentation {
  switch (action) {
    case "accept":
      return { label: "Accept", tone: "informational" };
    case "label":
      return { label: "Label", tone: "violet" };
    case "quarantine":
      return { label: "Quarantine", tone: "warning" };
    case "escalate":
      return { label: "Escalate", tone: "warning" };
    case "refuse":
      return { label: "Refuse", tone: "danger" };
  }
}

export function moderationStatusPresentation(
  status: ModerationSubjectStatus,
): ModerationStatusPresentation {
  switch (status) {
    case "settled":
      return {
        label: "Reducer state · settled",
        detail:
          "The selected evidence set produced a settled reducer projection. Individual inputs may still be rejected, pending or duplicated; this is not a pass, winner or current action.",
        tone: "informational",
      };
    case "conflicting":
      return {
        label: "Reducer state · conflicting",
        detail:
          "At least one supplied signer chain forks. No arrival order chooses a branch.",
        tone: "danger",
      };
    case "unverified":
      return {
        label: "Reducer state · unverified",
        detail:
          "No accepted decision was reconstructed, or an appeal or review still lacks its required procedure. Inspect every event result for the exact cause.",
        tone: "warning",
      };
    case "unsupported":
      return {
        label: "Reducer state · unsupported",
        detail: "The selected evidence references semantics this client does not implement.",
        tone: "violet",
      };
    case "retracted":
      return {
        label: "Reducer state · retracted",
        detail: "The selected evidence reconstructs a retracted subject state.",
        tone: "neutral",
      };
    case "absent":
      return {
        label: "Reducer state · absent",
        detail: "No applicable moderation subject was reconstructed from this selected folder.",
        tone: "neutral",
      };
  }
}

export function moderationTargetSummaries(
  inspection: ModerationInspectionSnapshot,
): ModerationTargetSummary[] {
  const targets = new Map<string, ModerationTargetSummary>();
  const target = (eventId: string): ModerationTargetSummary => {
    const existing = targets.get(eventId);
    if (existing) return existing;
    const created: ModerationTargetSummary = {
      targetEvent: eventId,
      attestationEventIds: [],
      decisionEventIds: [],
      actions: [],
      competingActions: false,
    };
    targets.set(eventId, created);
    return created;
  };

  for (const attestation of inspection.attestations) {
    target(attestation.targetEvent).attestationEventIds.push(attestation.eventId);
  }
  for (const decision of inspection.decisions) {
    const summary = target(decision.targetEvent);
    summary.decisionEventIds.push(decision.eventId);
    if (!summary.actions.includes(decision.action)) summary.actions.push(decision.action);
  }

  return [...targets.values()]
    .map((summary) => ({
      ...summary,
      attestationEventIds: [...summary.attestationEventIds].sort(),
      decisionEventIds: [...summary.decisionEventIds].sort(),
      actions: [...summary.actions].sort(),
      competingActions: summary.actions.length > 1,
    }))
    .sort((left, right) => left.targetEvent.localeCompare(right.targetEvent));
}

export function moderationEvidenceOmissions(
  inspection: ModerationInspectionSnapshot,
): string[] {
  const omissions: string[] = [];
  if (inspection.attestations.length === 0) omissions.push("No classifier claim was projected.");
  if (inspection.policies.length === 0) omissions.push("No inspectable policy was projected.");
  if (inspection.decisions.length === 0) omissions.push("No policy decision was projected.");
  if (inspection.appeals.length === 0) omissions.push("No appeal evidence was projected.");
  if (inspection.reviews.length === 0) omissions.push("No review evidence was projected.");
  return omissions;
}

export function moderationCodeLabel(value: string): string {
  return value.replaceAll("_", " ");
}

export function moderationLimitationLabel(value: ModerationOperationLimitation): string {
  switch (value) {
    case "proposed_unratified_profile":
      return "The profile is proposed and unratified.";
    case "classification_is_attributed_claim_not_truth":
      return "A classifier score is an attributed claim, not truth.";
    case "single_classifier_input_only":
      return "Each decision consumes one classifier input only.";
    case "appeal_eligibility_procedure_missing":
      return "No procedure establishes who may bring an appeal.";
    case "reviewer_eligibility_procedure_missing":
      return "No procedure establishes who may decide a review.";
    case "provider_adoption_and_enforcement_external":
      return "Service use and real-world action remain outside this reconstruction.";
    case "profile_dedicated_nonexpiring_core_device_keys_required":
      return "The candidate requires profile-dedicated, non-expiring Core device keys.";
    case "provider_sdk_and_continuity_dispatch_missing":
      return "The reducer preserves its inherited provider SDK and continuity dispatch limitation label.";
    case "selected_folder_not_globally_complete":
      return "The selected folder is not proof of globally complete moderation evidence.";
    case "no_chronology_or_current_policy_selection":
      return "EventId-sorted projections establish neither chronology nor a current policy.";
  }
}

export function moderationBasisPointsLabel(value: number): string {
  return `${(value / 100).toFixed(2)}%`;
}
