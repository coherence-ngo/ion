import {
  Activity,
  BookOpen,
  CircleOff,
  GitFork,
  Scale,
  ShieldQuestion,
} from "lucide-preact";
import { useState } from "preact/hooks";
import { hasNativeBridge, inspectModerationCase } from "../bridge/ionBridge";
import { Notice } from "../components/Notice";
import { StatusBadge } from "../components/StatusBadge";
import { operationFailureCode, operationFailureMessage } from "../domain/clientOperations";
import {
  MODERATION_PROFILE_BOUNDARY,
  moderationActionPresentation,
  moderationBasisPointsLabel,
  moderationCodeLabel,
  moderationEvidenceOmissions,
  moderationLimitationLabel,
  moderationStatusPresentation,
  moderationTargetSummaries,
  replaceModerationInspection,
} from "../domain/moderationOperations";
import type {
  ModerationDecisionProjection,
  ModerationInspectionSnapshot,
  ModerationPolicyProjection,
  ModerationSubjectStatus,
  StatusTone,
} from "../domain/types";
import { ViewHeader } from "./ViewHeader";

function moderationFailureMessage(error: unknown): string {
  switch (operationFailureCode(error)) {
    case "moderation_selection_rejected":
      return "The selected folder was unavailable or did not satisfy the bounded public-evidence selection rules.";
    case "moderation_input_rejected":
      return "The whole folder was refused because an input was linked, changed, malformed, unsupported, unsafe, or not an exact regular public evidence file.";
    case "moderation_bound_exceeded":
      return "The selected case exceeded its event, file, or aggregate byte bound. Nothing from it was accepted.";
    case "moderation_reconstruction_failed":
      return "The native reducer could not reconstruct this exact selected evidence set.";
    default:
      return operationFailureMessage(error);
  }
}

function eventStatusTone(status: ModerationSubjectStatus): StatusTone {
  switch (status) {
    case "settled": return "informational";
    case "conflicting": return "danger";
    case "unverified": return "warning";
    case "unsupported": return "violet";
    case "retracted":
    case "absent":
      return "neutral";
  }
}

function ExactId({ label, value }: { label: string; value: string }) {
  return (
    <div class="moderation-exact-id">
      <span>{label}</span>
      <code>{value}</code>
    </div>
  );
}

function PolicySummary({ policy }: { policy: ModerationPolicyProjection }) {
  const defaultAction = moderationActionPresentation(policy.defaultAction);
  return (
    <article class="moderation-policy-card">
      <header>
        <div>
          
          <h3>{policy.policyIdentifier} · version {policy.policyVersion}</h3>
        </div>
        <StatusBadge tone={defaultAction.tone}>Default · {defaultAction.label}</StatusBadge>
      </header>
      <dl class="moderation-fact-grid">
        <div><dt>Context</dt><dd>{policy.context}</dd></div>
        <div><dt>Issuer identity</dt><dd><code>{policy.issuerIdentity}</code></dd></div>
        <div><dt>Policy EventId</dt><dd><code>{policy.eventId}</code></dd></div>
        <div><dt>Service action</dt><dd>{policy.providerAdopted ? "Unexpected true value" : "Not established"}</dd></div>
      </dl>
      <details class="moderation-details">
        <summary>Review {policy.rules.length} deterministic rule{policy.rules.length === 1 ? "" : "s"}</summary>
        <ol class="moderation-rule-list">
          {policy.rules.map((rule, index) => {
            const action = moderationActionPresentation(rule.action);
            return (
              <li key={`${policy.eventId}-${index}`}>
                <div><strong>Rule {index + 1}</strong><StatusBadge tone={action.tone}>{action.label}</StatusBadge></div>
                <p>
                  {rule.conditions.map((condition) => (
                    `${moderationCodeLabel(condition.category)} ${condition.comparator === "at_least" ? "at least" : "less than"} ${moderationBasisPointsLabel(condition.thresholdBasisPoints)}`
                  )).join(" and ")}
                </p>
                <small>Reason code: <code>{rule.reasonCode}</code></small>
              </li>
            );
          })}
        </ol>
      </details>
      <div class="moderation-inert-route">
        <span>Recorded appeal route · display only</span>
        <code>{policy.appealRoute}</code>
        <small>This client does not open, submit to, or validate the route.</small>
      </div>
    </article>
  );
}

function DecisionCard({
  decision,
  policy,
}: {
  decision: ModerationDecisionProjection;
  policy: ModerationPolicyProjection | undefined;
}) {
  const action = moderationActionPresentation(decision.action);
  return (
    <article class="moderation-decision-card">
      <header>
        <div>
          
          <h3>{policy ? `${policy.policyIdentifier} · version ${policy.policyVersion}` : "Policy evidence unavailable"}</h3>
        </div>
        <StatusBadge tone={action.tone}>{action.label}</StatusBadge>
      </header>
      <p>
        This attributed result reproduces the referenced restricted policy evaluation. It is
        preserved beside other issuers' results and is not selected as a current action.
      </p>
      <dl class="moderation-fact-grid">
        <div><dt>Decision EventId</dt><dd><code>{decision.eventId}</code></dd></div>
        <div><dt>Policy EventId</dt><dd><code>{decision.policyEventId}</code></dd></div>
        <div><dt>Classifier claim EventId</dt><dd><code>{decision.attestationEventId}</code></dd></div>
        <div><dt>Issuer identity</dt><dd><code>{decision.issuerIdentity}</code></dd></div>
        <div><dt>Exact rule reproduction</dt><dd>{decision.exactEvaluation ? "Yes" : "No"}</dd></div>
        <div><dt>Service action</dt><dd>{decision.providerAdopted ? "Unexpected true value" : "Not established"}</dd></div>
      </dl>
      <div class="moderation-reason-row">
        <strong>Attributed reason codes</strong>
        <div>{decision.reasonCodes.map((reason) => <code key={reason}>{reason}</code>)}</div>
      </div>
    </article>
  );
}

function ModerationResult({ inspection }: { inspection: ModerationInspectionSnapshot }) {
  const [visiblePolicyCount, setVisiblePolicyCount] = useState(8);
  const status = moderationStatusPresentation(inspection.status);
  const targets = moderationTargetSummaries(inspection);
  const omissions = moderationEvidenceOmissions(inspection);
  const policyById = new Map(inspection.policies.map((policy) => [policy.eventId, policy]));
  const visiblePolicies = inspection.policies.slice(0, visiblePolicyCount);

  return (
    <div class="moderation-result" aria-live="polite">
      <section class="moderation-case-overview" aria-labelledby="moderation-case-title">
        <div class="moderation-case-overview__heading">
          <div>
            
            <h2 id="moderation-case-title">{inspection.sourceLabel}</h2>
          </div>
          <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
        </div>
        <p>{status.detail}</p>
        <div class="moderation-counts" aria-label="Selected evidence counts">
          <div><span>Selected files</span><strong>{inspection.selectedEventCount.toLocaleString()}</strong></div>
          <div><span>Core evidence</span><strong>{inspection.coreEventCount.toLocaleString()}</strong></div>
          <div><span>Moderation evidence</span><strong>{inspection.moderationEventCount.toLocaleString()}</strong></div>
          <div><span>Event results</span><strong>{inspection.eventResults.length.toLocaleString()}</strong></div>
        </div>
        <Notice title="Reducer state is not an overall verdict" tone="warning">
          {inspection.warning} Every input result remains visible below. Projection order is not
          chronology, and a settled reducer state is not a Gate pass, winner, or live action.
        </Notice>
      </section>

      <section aria-labelledby="moderation-targets-title">
        <div class="section-heading">
          <div><h2 id="moderation-targets-title">Targets and attributed classifier claims</h2></div>
          <GitFork size={20} aria-hidden="true" />
        </div>
        {targets.length === 0 ? (
          <Notice title="No target projection" tone="warning">
            The selected folder produced no classifier claim or policy decision target.
          </Notice>
        ) : (
          <div class="moderation-target-list">
            {targets.map((target) => {
              const attestations = inspection.attestations.filter((item) => item.targetEvent === target.targetEvent);
              const decisions = inspection.decisions.filter((item) => item.targetEvent === target.targetEvent);
              return (
                <article class="moderation-target" key={target.targetEvent}>
                  <header>
                    <div>
                      <span class="eyebrow">Immutable target EventId</span>
                      <code>{target.targetEvent}</code>
                    </div>
                    <StatusBadge tone={target.competingActions ? "warning" : "neutral"}>
                      {target.competingActions ? "Competing actions preserved" : "No current action selected"}
                    </StatusBadge>
                  </header>

                  {attestations.map((attestation) => (
                    <section class="moderation-attestation" key={attestation.eventId}>
                      <div class="moderation-attestation__heading">
                        <div>
                          
                          <h3>{attestation.classifierIdentifier}</h3>
                          <small>Model version {attestation.modelVersion}</small>
                        </div>
                        <StatusBadge tone="warning">Truth {moderationCodeLabel(attestation.truthStatus)}</StatusBadge>
                      </div>
                      <div class="moderation-score-list">
                        {attestation.scores.map((score) => {
                          const width = Math.max(0, Math.min(100, score.scoreBasisPoints / 100));
                          return (
                            <div class="moderation-score" key={score.category}>
                              <div>
                                <span>{moderationCodeLabel(score.category)}</span>
                                <strong>{moderationBasisPointsLabel(score.scoreBasisPoints)} attributed score</strong>
                              </div>
                              <span class="moderation-score__track" aria-hidden="true">
                                <span style={{ width: `${width}%` }} />
                              </span>
                            </div>
                          );
                        })}
                      </div>
                      <dl class="moderation-fact-grid">
                        <div><dt>Claim EventId</dt><dd><code>{attestation.eventId}</code></dd></div>
                        <div><dt>Classifier identity</dt><dd><code>{attestation.classifierIdentity}</code></dd></div>
                        <div><dt>Classifier-attributed uncertainty field</dt><dd>{moderationBasisPointsLabel(attestation.uncertaintyBasisPoints)}</dd></div>
                        <div><dt>Service action</dt><dd>{attestation.providerAdopted ? "Unexpected true value" : "Not established"}</dd></div>
                      </dl>
                      <details class="moderation-details">
                        <summary>Inspect classifier evidence references</summary>
                        <ExactId label="Inference settings digest" value={attestation.inferenceSettingsDigest} />
                        {attestation.evidenceReferences.length > 0 ? (
                          <ol class="moderation-id-list">
                            {attestation.evidenceReferences.map((reference) => <li key={reference}><code>{reference}</code></li>)}
                          </ol>
                        ) : <p>No evidence digest was supplied.</p>}
                      </details>
                    </section>
                  ))}

                  <div class="moderation-decision-grid">
                    {decisions.map((decision) => (
                      <DecisionCard
                        decision={decision}
                        policy={policyById.get(decision.policyEventId)}
                        key={decision.eventId}
                      />
                    ))}
                  </div>
                  {decisions.length > 0 ? (
                    <Notice title={target.competingActions ? "Different actions remain side by side" : "No current action is inferred"} tone="warning">
                      {target.actions.length > 0
                        ? `This folder contains attributed decision action${target.actions.length === 1 ? "" : "s"}: ${target.actions.map((action) => moderationActionPresentation(action).label).join(" and ")}. `
                        : ""}
                      The candidate defines no chronology, active policy, silent winner, or real-world action.
                    </Notice>
                  ) : null}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section aria-labelledby="moderation-policies-title">
        <div class="section-heading">
          <div><h2 id="moderation-policies-title">Rules and routes remain inspectable</h2></div>
          <BookOpen size={20} aria-hidden="true" />
        </div>
        {inspection.policies.length > 0 ? (
          <>
            <div class="moderation-policy-grid">
              {visiblePolicies.map((policy) => <PolicySummary policy={policy} key={policy.eventId} />)}
            </div>
            {visiblePolicies.length < inspection.policies.length ? (
              <div class="moderation-show-more">
                <small>Showing {visiblePolicies.length} of {inspection.policies.length} EventId-sorted policies.</small>
                <button
                  class="secondary-button"
                  onClick={() => setVisiblePolicyCount((count) => Math.min(count + 8, inspection.policies.length))}
                >
                  Show more policies
                </button>
              </div>
            ) : null}
          </>
        ) : <Notice title="No policy projection">No accepted policy evidence was reconstructed.</Notice>}
      </section>

      <section aria-labelledby="moderation-human-evidence-title">
        <div class="section-heading">
          <div><h2 id="moderation-human-evidence-title">Appeals and reviews</h2></div>
          <Scale size={20} aria-hidden="true" />
        </div>
        <div class="moderation-human-grid">
          {inspection.appeals.map((appeal) => {
            const action = moderationActionPresentation(appeal.requestedAction);
            return (
              <article key={appeal.eventId}>
                <header><div><h3>Requested action</h3></div><StatusBadge tone={action.tone}>{action.label}</StatusBadge></header>
                <dl class="moderation-fact-grid">
                  <div><dt>Appeal EventId</dt><dd><code>{appeal.eventId}</code></dd></div>
                  <div><dt>Decision EventId</dt><dd><code>{appeal.decisionEventId}</code></dd></div>
                  <div><dt>Statement digest</dt><dd><code>{appeal.statementDigest}</code></dd></div>
                  <div><dt>Appellant identity</dt><dd><code>{appeal.appellantIdentity}</code></dd></div>
                  <div><dt>Standing procedure</dt><dd>{appeal.eligibilityEstablished ? "Unexpected true value" : "Not established"}</dd></div>
                  <div><dt>Earlier records</dt><dd>{appeal.mutatesPriorEvents ? "Unexpected mutation claim" : "Unchanged"}</dd></div>
                </dl>
              </article>
            );
          })}
          {inspection.reviews.map((review) => {
            const action = moderationActionPresentation(review.outcome);
            return (
              <article key={review.eventId}>
                <header><div><h3>{review.reviewerIdentifier}</h3></div><StatusBadge tone={action.tone}>{action.label}</StatusBadge></header>
                <dl class="moderation-fact-grid">
                  <div><dt>Review EventId</dt><dd><code>{review.eventId}</code></dd></div>
                  <div><dt>Decision EventId</dt><dd><code>{review.decisionEventId}</code></dd></div>
                  <div><dt>Appeal EventId</dt><dd><code>{review.appealEventId ?? "None referenced"}</code></dd></div>
                  <div><dt>Reviewer identity</dt><dd><code>{review.reviewerIdentity}</code></dd></div>
                  <div><dt>Reviewer procedure</dt><dd>{review.eligibilityEstablished ? "Unexpected true value" : "Not established"}</dd></div>
                  <div><dt>Earlier records</dt><dd>{review.mutatesPriorEvents ? "Unexpected mutation claim" : "Unchanged"}</dd></div>
                </dl>
                <div class="moderation-reason-row"><strong>Recorded reasons</strong><div>{review.reasonCodes.map((reason) => <code key={reason}>{reason}</code>)}</div></div>
              </article>
            );
          })}
        </div>
        {inspection.appeals.length === 0 && inspection.reviews.length === 0 ? (
          <Notice title="No appeal or review projection">Absence in this folder is not proof that no appeal or review exists elsewhere.</Notice>
        ) : null}
      </section>

      <section aria-labelledby="moderation-diagnostics-title">
        <div class="section-heading">
          <div><h2 id="moderation-diagnostics-title">Diagnostics and omissions</h2></div>
          <Activity size={20} aria-hidden="true" />
        </div>
        <div class="moderation-diagnostic-list">
          {inspection.eventResults.map((result, index) => (
            <details key={`${result.eventId ?? "invalid"}-${index}`}>
              <summary>
                <span class="moderation-diagnostic-label">
                  <strong>Evidence item {index + 1} · {result.kind ?? "unparsed event"}</strong>
                  <code>{result.inputLabel}</code>
                </span>
                <StatusBadge tone={eventStatusTone(result.status)}>{moderationCodeLabel(result.status)}</StatusBadge>
              </summary>
              <dl class="moderation-fact-grid">
                <div><dt>Disposition</dt><dd>{moderationCodeLabel(result.disposition)}</dd></div>
                <div><dt>Reason</dt><dd>{moderationCodeLabel(result.reason)}</dd></div>
                <div><dt>EventId</dt><dd><code>{result.eventId ?? "Unavailable"}</code></dd></div>
                <div><dt>IdentityId</dt><dd><code>{result.identityId ?? "Unavailable"}</code></dd></div>
                <div><dt>Signer attribution</dt><dd>{result.authorizedSigner ? "Established for the event kind" : "Not established"}</dd></div>
                <div><dt>Profile declaration</dt><dd>{result.profileAuthoritative ? moderationCodeLabel(result.authorityScope) : "Not established"}</dd></div>
              </dl>
              {result.missingDependencies.length > 0 ? (
                <div class="moderation-missing-list"><strong>Missing dependency EventIds</strong><ul>{result.missingDependencies.map((id) => <li key={id}><code>{id}</code></li>)}</ul></div>
              ) : null}
              {result.missingProcedures.length > 0 ? (
                <div class="moderation-missing-list"><strong>Procedures not supplied</strong><ul>{result.missingProcedures.map((item) => <li key={item}>{moderationCodeLabel(item)}</li>)}</ul></div>
              ) : null}
            </details>
          ))}
        </div>
        <div class="moderation-limit-grid">
          <article>
            <CircleOff size={19} aria-hidden="true" />
            <h3>Missing records</h3>
            {omissions.length > 0 ? <ul>{omissions.map((item) => <li key={item}>{item}</li>)}</ul> : <p>All five projection families appear in this selected folder.</p>}
          </article>
          <article>
            <ShieldQuestion size={19} aria-hidden="true" />
            <h3>Limits of this preview</h3>
            <ul>{inspection.operationLimitations.map((item) => <li key={item}>{moderationLimitationLabel(item)}</li>)}</ul>
          </article>
        </div>
      </section>
    </div>
  );
}

export function ModerationView() {
  const native = hasNativeBridge();
  const [inspection, setInspection] = useState<ModerationInspectionSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const inspect = async () => {
    if (!native || loading) return;
    setLoading(true);
    setFailure(null);
    try {
      await replaceModerationInspection(inspectModerationCase, setInspection);
    } catch (error) {
      setFailure(moderationFailureMessage(error));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div class="view-stack moderation-view">
      <ViewHeader
        title="Moderation"
        description="Open a folder to read recorded decisions, the policies behind them, and any appeals."
        aside={<StatusBadge tone="warning">Proposed · unratified</StatusBadge>}
      />

      <section class="moderation-selector" aria-labelledby="moderation-selector-title">
        <div class="moderation-selector__heading">
          <span class="composer-mark"><Scale size={20} aria-hidden="true" /></span>
          <div>
            
            <h2 id="moderation-selector-title">Choose an evidence folder</h2>
          </div>
        </div>
        <p>
          The native reducer checks every selected regular file as one all-or-nothing evidence
          set. Choosing again clears the previous result before the picker opens.
        </p>
        <button class="primary-button" disabled={!native || loading} onClick={() => void inspect()}>
          <ShieldQuestion size={16} aria-hidden="true" />
          {loading ? "Reconstructing exact evidence…" : "Choose moderation evidence folder"}
        </button>
        <small>{MODERATION_PROFILE_BOUNDARY}</small>
        {!native ? (
          <Notice title="Desktop native application required">
            Folder inspection is unavailable in this browser or mobile shell. No file was read.
          </Notice>
        ) : null}
        {failure ? <Notice title="Moderation evidence not accepted" tone="danger">{failure}</Notice> : null}
      </section>

      {inspection ? <ModerationResult inspection={inspection} /> : (
        <section class="empty-state compact" aria-labelledby="moderation-empty-title">
          <span class="empty-state__icon"><GitFork size={28} aria-hidden="true" /></span>
          <h2 id="moderation-empty-title">No folder selected</h2>
          <p>
            Nothing here is a hidden content verdict. Select exact public evidence to inspect
            attributed claims and disagreements without choosing a winner.
          </p>
        </section>
      )}
    </div>
  );
}
