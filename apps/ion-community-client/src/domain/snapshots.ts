import type {
  CapabilitySnapshot,
  ClientSessionSnapshot,
  DiagnosticSnapshot,
  ProviderSnapshot,
  RuntimeSnapshots,
} from "./types";

export const fallbackCapabilities: CapabilitySnapshot = {
  schema: "ion-client-capabilities/1",
  runtime_surface: "browser_fallback",
  source: "native bridge not connected; shared engine registry not loaded; local adapters not loaded",
  warning:
    "This browser fallback does not copy the capability registry. Local signing, queue inspection and public-event export remain disabled until the Tauri shell reads the shared Rust engine truth.",
  connected_read_only: [],
  connected_local_mutations: [],
  capabilities: [],
};

export const fallbackDiagnostics: DiagnosticSnapshot = {
  schema: "ion.community-client-diagnostic-reference@0.1",
  source: "embedded canonical-language reference; no event evaluated",
  warning:
    "These are definitions, not results about an identity, record, provider, or community.",
  states: [
    {
      key: "invalid",
      label: "Invalid",
      description: "The cryptographic, encoding, schema, or capability requirements fail.",
      tone: "danger",
    },
    {
      key: "conflicting",
      label: "Conflicting",
      description: "Valid records produce unresolved competing histories or claims.",
      tone: "warning",
    },
    {
      key: "unsupported",
      label: "Unsupported",
      description: "This client does not implement the referenced profile or semantic version.",
      tone: "violet",
    },
    {
      key: "unobserved",
      label: "Unobserved",
      description: "No acceptable evidence establishes observation for the relevant procedure.",
      tone: "informational",
    },
    {
      key: "unverified",
      label: "Unverified",
      description: "Necessary evidence has not yet been obtained or checked.",
      tone: "neutral",
    },
    {
      key: "valid_non_authoritative",
      label: "Valid, not authoritative",
      description: "The record is authentic but does not grant the claimed power.",
      tone: "informational",
    },
    {
      key: "authoritative_within_scope",
      label: "Authoritative within scope",
      description: "The authority lineage succeeds only for the declared action and context.",
      tone: "positive",
    },
  ],
};

export const fallbackProviders: ProviderSnapshot = {
  schema: "ion.community-client-provider-snapshot@0.1",
  source: "embedded empty snapshot; no provider connector",
  local_reachability: "not_checked",
  configured_endpoints: 0,
  signed_claims_checked: 0,
  warning:
    "No endpoint was contacted. Process liveness, read readiness, write readiness, retention, custody, and independence are not known.",
};

export const fallbackSession: ClientSessionSnapshot = {
  schema: "ion.community-client-session@0.1",
  source: "embedded empty session",
  identity_loaded: false,
  vault_opened: false,
  keys_created: false,
  signatures_produced: false,
  provider_requests_made: false,
  warning: "No native identity or authorship operation has occurred in this browser fallback.",
};

export const fallbackSnapshots: RuntimeSnapshots = {
  capabilities: fallbackCapabilities,
  diagnostics: fallbackDiagnostics,
  providers: fallbackProviders,
  session: fallbackSession,
};
