import { Edit3, LockKeyhole } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  cancelPendingOperation,
  confirmProfileUpdate,
  hasNativeBridge,
  prepareExistingProfileUpdate,
} from "../bridge/ionBridge";
import {
  heldProfileReviewCustody,
  heldProfileReviewIsStale,
  localProfileSignerIssue,
  operationFailureMessage,
  profileDraftIssue,
  profileOperationFailureNotice,
  type HeldProfileReviewCustody,
  type ProfileOperationStage,
} from "../domain/clientOperations";
import type {
  PreparedProfileUpdate,
  RecoveredIdentitySnapshot,
} from "../domain/types";
import { Notice } from "./Notice";
import { SigningReviewCard } from "./SigningReviewCard";

interface ProfileUpdateFlowProps {
  identity: RecoveredIdentitySnapshot;
  onApplied: (identity: RecoveredIdentitySnapshot) => void;
}

interface ProfileOperationFailure {
  stage: ProfileOperationStage;
  message: string;
}

interface HeldProfileReview {
  update: PreparedProfileUpdate;
  custody: HeldProfileReviewCustody;
}

export function ProfileUpdateFlow({ identity, onApplied }: ProfileUpdateFlowProps) {
  const [displayName, setDisplayName] = useState(identity.profile.display_name ?? "");
  const [biography, setBiography] = useState(identity.profile.biography ?? "");
  const [draftTouched, setDraftTouched] = useState(false);
  const [prepared, setPrepared] = useState<HeldProfileReview | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<ProfileOperationFailure | null>(null);
  const native = hasNativeBridge();
  const signerIssue = localProfileSignerIssue(identity);
  const localSigner = signerIssue === null;
  const issue = profileDraftIssue(displayName, biography);
  const staleReview = prepared !== null && heldProfileReviewIsStale(prepared.custody, identity);

  useEffect(() => {
    if (!draftTouched) {
      setDisplayName(identity.profile.display_name ?? "");
      setBiography(identity.profile.biography ?? "");
    }
  }, [identity, draftTouched]);

  useEffect(() => () => {
    void cancelPendingOperation().catch(() => undefined);
  }, []);

  const prepare = async (event: SubmitEvent) => {
    event.preventDefault();
    if (issue || !localSigner) return;
    setBusy(true);
    setFailure(null);
    try {
      await cancelPendingOperation();
      const next = await prepareExistingProfileUpdate({
        displayName,
        biography: biography.length > 0 ? biography : null,
      });
      if (next) {
        const custody = heldProfileReviewCustody(identity);
        if (!custody) {
          throw { code: "profile_preparation_rejected" };
        }
        setPrepared({ update: next, custody });
        setConfirmed(false);
      }
    } catch (error) {
      setFailure({ stage: "prepare", message: operationFailureMessage(error) });
    } finally {
      setBusy(false);
    }
  };

  const discardReview = async () => {
    setBusy(true);
    try {
      await cancelPendingOperation();
      setPrepared(null);
      setConfirmed(false);
      setFailure(null);
    } catch (error) {
      setFailure({ stage: "discard", message: operationFailureMessage(error) });
    } finally {
      setBusy(false);
    }
  };

  const apply = async () => {
    if (!prepared || staleReview || !confirmed) return;
    setBusy(true);
    setFailure(null);
    try {
      const nextIdentity = await confirmProfileUpdate(prepared.update.signingReview.summaryId);
      setPrepared(null);
      setConfirmed(false);
      setDisplayName(nextIdentity.profile.display_name ?? "");
      setBiography(nextIdentity.profile.biography ?? "");
      setDraftTouched(false);
      onApplied(nextIdentity);
    } catch (error) {
      // Native confirmation consumes the pending review before storage work.
      // Recovery begins from a freshly prepared review, never a hidden retry.
      setPrepared(null);
      setConfirmed(false);
      setFailure({ stage: "apply", message: operationFailureMessage(error) });
    } finally {
      setBusy(false);
    }
  };

  if (prepared && staleReview) {
    const discardNotice = profileOperationFailureNotice("discard");
    return (
      <section class="profile-editor" aria-labelledby="stale-profile-review-title">
        <div class="section-heading">
          <div><h2 id="stale-profile-review-title">Your saved identity changed</h2></div>
          <Edit3 size={20} aria-hidden="true" />
        </div>
        <p>
          The reconstructed identity, its current profile event, or the locally held signing
          device changed while this profile review was displayed, so its exact
          SummaryId no longer describes the current custody state and the native boundary would
          reject it. Your display name and biography draft is preserved exactly as typed.
        </p>
        <div class="profile-editor__actions">
          <button class="secondary-button" disabled={busy} onClick={discardReview}>
            {busy ? "Discarding stale review…" : "Discard the stale review and keep my draft"}
          </button>
          <small>Discarding releases the held native review. Nothing was signed or saved.</small>
        </div>
        {failure ? (
          <Notice title="Stale review not discarded" tone="danger">
            {failure.message} {discardNotice.guidance}
          </Notice>
        ) : null}
      </section>
    );
  }

  if (prepared) {
    const notice = failure ? profileOperationFailureNotice(failure.stage) : null;
    return (
      <div class="operation-stack">
        <SigningReviewCard
          review={prepared.update.signingReview}
          fields={[
            { label: "Signature purpose", value: "Publish this exact profile successor" },
            { label: "Current display name", value: prepared.update.currentProfile.displayName },
            { label: "New display name", value: prepared.update.proposedProfile.displayName },
            { label: "Current biography", value: prepared.update.currentProfile.biography ?? "None" },
            { label: "New biography", value: prepared.update.proposedProfile.biography ?? "None" },
          ]}
          warning={prepared.update.warning}
          confirmed={confirmed}
          applying={busy}
          onConfirmed={setConfirmed}
          onApply={apply}
          onCancel={discardReview}
          expectedImpact="ordinary"
          expectedKind="profile.update"
          reviewTitle="Review this profile successor"
          confirmationNote="I understand this ordinary authored signature applies only the displayed profile successor after a fresh custody-state check."
          applyLabel="Confirm profile SummaryId and apply"
          applyingLabel="Applying exact profile successor…"
          cancelLabel="Discard profile review"
        />
        {failure && notice ? (
          <Notice title={notice.title} tone="danger">
            {failure.message} {notice.guidance}
          </Notice>
        ) : null}
      </div>
    );
  }

  return (
    <section class="profile-editor" aria-labelledby="profile-editor-title">
      <div class="section-heading">
        <div><h2 id="profile-editor-title">Update public profile</h2></div>
        <Edit3 size={20} aria-hidden="true" />
      </div>
      <p>
        Display name and biography are the only public profile fields. Confirming signs one public
        profile event that replaces the previous one: anyone holding your public evidence can read
        both fields, they are never encrypted, and they never become or replace your IdentityId.
      </p>
      <form onSubmit={prepare}>
        <label class="form-field">
          <span>Display name</span>
          <input
            value={displayName}
            onInput={(event) => {
              setDisplayName(event.currentTarget.value);
              setDraftTouched(true);
            }}
            autoComplete="name"
            aria-describedby="display-name-bound"
          />
          <small id="display-name-bound">1–128 UTF-8 bytes · {new TextEncoder().encode(displayName).byteLength} used · published exactly as typed, including spaces</small>
        </label>
        <label class="form-field">
          <span>Biography <small>optional</small></span>
          <textarea
            value={biography}
            onInput={(event) => {
              setBiography(event.currentTarget.value);
              setDraftTouched(true);
            }}
            rows={5}
            aria-describedby="biography-bound"
          />
          <small id="biography-bound">Up to 2,048 UTF-8 bytes · {new TextEncoder().encode(biography).byteLength} used · an empty field publishes no biography and removes a published one</small>
        </label>
        {issue ? <p class="field-error" role="alert">{issue}</p> : null}
        <div class="profile-editor__actions">
          <button class="primary-button" disabled={!native || !localSigner || Boolean(issue) || busy} type="submit">
            {busy ? "Preparing review…" : "Choose custody and prepare review"}
          </button>
          <small><LockKeyhole size={14} aria-hidden="true" /> Preparation does not sign or save.</small>
        </div>
      </form>
      {!native ? <Notice title="Native application required">Open the installed app to edit your profile.</Notice> : null}
      {native && signerIssue ? <Notice title="Local authority unavailable" tone="warning">{signerIssue} </Notice> : null}
      {failure ? (
        <Notice title={profileOperationFailureNotice(failure.stage).title} tone="danger">
          {failure.message}
          {failure.stage === "apply"
            ? ` ${profileOperationFailureNotice("apply").guidance}`
            : ""}
        </Notice>
      ) : null}
    </section>
  );
}
