import type { CommunityDisclosureSnapshot } from "./types";

export const COMMUNITY_SELECTION_DIGEST_LABEL = "Unsigned local selection digest";
export const COMMUNITY_SELECTION_DIGEST_BOUNDARY =
  "Not a signature, bootstrap identifier, adoption record or authority.";

export type ProviderFundingClaimField =
  | "pricing"
  | "sponsorship"
  | "billing principal"
  | "intermediary fees";

export function providerFundingClaimLabel(
  role: "primary" | "secondary",
  field: ProviderFundingClaimField,
): string {
  return `${role} provider signed ${field} claim`;
}

export async function replaceCommunityDisclosureSelection(
  inspect: () => Promise<CommunityDisclosureSnapshot | null>,
  replace: (selection: CommunityDisclosureSnapshot | null) => void,
): Promise<CommunityDisclosureSnapshot | null> {
  replace(null);
  const selection = await inspect();
  replace(selection);
  return selection;
}
