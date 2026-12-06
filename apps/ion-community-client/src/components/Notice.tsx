import { AlertTriangle, Info, ShieldAlert } from "lucide-preact";
import type { ComponentChildren } from "preact";

interface NoticeProps {
  title: string;
  tone?: "neutral" | "warning" | "danger";
  children: ComponentChildren;
}

export function Notice({ title, tone = "neutral", children }: NoticeProps) {
  const Icon = tone === "danger" ? ShieldAlert : tone === "warning" ? AlertTriangle : Info;
  return (
    <aside
      class="notice"
      data-tone={tone}
      aria-label={title}
      role={tone === "danger" ? "alert" : undefined}
    >
      <Icon size={19} strokeWidth={1.8} aria-hidden="true" />
      <div>
        <strong>{title}</strong>
        <div class="notice__body">{children}</div>
      </div>
    </aside>
  );
}
