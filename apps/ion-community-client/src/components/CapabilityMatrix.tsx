import { Ban, Check, Code2, Eye } from "lucide-preact";
import type { ClientCapability } from "../domain/types";
import { StatusBadge } from "./StatusBadge";

interface CapabilityMatrixProps {
  capabilities: ClientCapability[];
  connectedReadOnly: string[];
  connectedLocalMutations: string[];
}

function presentation(
  capability: ClientCapability,
  connectedReadOnly: string[],
  connectedLocalMutations: string[],
) {
  if (connectedLocalMutations.includes(capability.id)) {
    return {
      label: "Connected locally",
      tone: "positive" as const,
      Icon: Check,
      reason: "Exact-reviewed native custody flow; synthetic local use only and no provider contact.",
    };
  }
  switch (capability.state.state) {
    case "available":
      if (connectedReadOnly.includes(capability.id)) {
        return {
          label: "Connected read only",
          tone: "positive" as const,
          Icon: Eye,
          reason: "Connected to the shared Rust engine without a mutation command.",
        };
      }
      return {
        label: "Engine available",
        tone: "informational" as const,
        Icon: Check,
        reason: "Backed by the shared Rust engine; this visual shell exposes no action command yet.",
      };
    case "read_only":
      return {
        label: "Read only",
        tone: "neutral" as const,
        Icon: Eye,
        reason: capability.state.reason_code,
      };
    case "synthetic_only":
      return {
        label: "Synthetic only",
        tone: "warning" as const,
        Icon: Code2,
        reason: capability.state.reason_code,
      };
    case "blocked":
      return {
        label: "Not implemented",
        tone: "danger" as const,
        Icon: Ban,
        reason: capability.state.reason_code,
      };
  }
}

export function CapabilityMatrix({
  capabilities,
  connectedReadOnly,
  connectedLocalMutations,
}: CapabilityMatrixProps) {
  return (
    <div class="capability-list" aria-label="Runtime capability matrix">
      {capabilities.map((capability) => {
        const { label, tone, Icon, reason } = presentation(
          capability,
          connectedReadOnly,
          connectedLocalMutations,
        );
        return (
          <article class="capability-row" key={capability.id}>
            <div class="capability-row__icon" aria-hidden="true">
              <Icon size={18} strokeWidth={1.8} />
            </div>
            <div class="capability-row__copy">
              <h3>{capability.label}</h3>
              <p>{reason.replaceAll("_", " ")}</p>
            </div>
            <StatusBadge tone={tone}>{label}</StatusBadge>
          </article>
        );
      })}
    </div>
  );
}
