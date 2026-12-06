import type { ComponentChildren } from "preact";

interface ViewHeaderProps {
  title: string;
  description?: string;
  aside?: ComponentChildren;
}

export function ViewHeader({ title, description, aside }: ViewHeaderProps) {
  return (
    <header class="view-header">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {aside ? <div class="view-header__aside">{aside}</div> : null}
    </header>
  );
}
