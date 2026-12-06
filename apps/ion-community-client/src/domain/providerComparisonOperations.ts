import type { ProviderComparisonSnapshot } from "./types";

export const PROVIDER_COMPARISON_DIGEST_LABEL = "Unsigned local comparison digest";
export const PROVIDER_COMPARISON_DIGEST_BOUNDARY =
  "Not a provider selection, recommendation, service check, independence proof or authority.";

export async function replaceProviderComparisonSelection(
  inspect: () => Promise<ProviderComparisonSnapshot | null>,
  replace: (selection: ProviderComparisonSnapshot | null) => void,
): Promise<ProviderComparisonSnapshot | null> {
  replace(null);
  const selection = await inspect();
  replace(selection);
  return selection;
}
