import { Badge } from "./Badge";

export function PageHeader({ title, subtitle, badge, actions }) {
  return (
    <header className="ui-page-header">
      <div>
        {badge ? <Badge tone="info">{badge}</Badge> : null}
        <h1 className="ui-page-header__title">{title}</h1>
        {subtitle ? <p className="ui-page-header__subtitle">{subtitle}</p> : null}
      </div>
      {actions ? <div className="ui-page-header__actions">{actions}</div> : null}
    </header>
  );
}
