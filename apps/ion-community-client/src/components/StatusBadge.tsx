import type { ComponentChildren } from "preact";
import type { StatusTone } from "../domain/types";

interface StatusBadgeProps {
  tone?: StatusTone;
  children: ComponentChildren;
}

export function StatusBadge({ tone = "neutral", children }: StatusBadgeProps) {
  return (
    <span class="status-badge" data-tone={tone}>
      <span class="status-badge__dot" aria-hidden="true" />
      {children}
    </span>
  );
}
