import { createHash } from "node:crypto";

import type {
  Custody02ObjectKind,
  IonSdk,
} from "../../../packages/ion-sdk/src/types.ts";

const EVIDENCE_VIEW_ID_DOMAIN = "ion:conformance:evidence-view:v0\0";

function sha256(...parts: readonly Uint8Array[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

/**
 * Matches BLOBs by their content digest and EVENTs only after the SDK/Core
 * verifier derives an EventId from one complete, structurally admitted event.
 */
export function custodyObjectMatches(
  sdk: IonSdk,
  kind: Custody02ObjectKind,
  objectId: string,
  bytes: Uint8Array,
): boolean {
  if (kind === "blob") return sha256(bytes) === objectId;
  const count = Buffer.alloc(4);
  count.writeUInt32BE(1);
  const length = Buffer.alloc(8);
  length.writeBigUInt64BE(BigInt(bytes.byteLength));
  const evidenceViewId = sha256(
    Buffer.from(EVIDENCE_VIEW_ID_DOMAIN, "utf8"),
    count,
    length,
    Buffer.from(sha256(bytes), "hex"),
  );
  try {
    const result = sdk.event.verify({
      operation: "event.verify",
      requestLabel: "custody-event-object",
      input: { label: "custody-object", bytes: new Uint8Array(bytes) },
      evidenceViewId: { type: "evidence_view_id", hex: evidenceViewId },
    });
    return result.computed_identifiers.event_id === objectId;
  } catch {
    return false;
  }
}
