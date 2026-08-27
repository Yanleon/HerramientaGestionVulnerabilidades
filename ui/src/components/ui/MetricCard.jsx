import { Card } from "./Card";

export function MetricCard({ label, value, detail, tone = "accent", icon, className = "" }) {
  return (
    <Card className={["ui-metric-card", `ui-metric-card--${tone}`, className].filter(Boolean).join(" ")}>
      <div className="ui-metric-card__row">
        <div>
          <p className="ui-metric-card__label">{label}</p>
          <p className="ui-metric-card__value">{value}</p>
          {detail ? <p className="ui-metric-card__detail">{detail}</p> : null}
        </div>
        {icon ? <div className="ui-metric-card__icon" aria-hidden="true">{icon}</div> : null}
      </div>
    </Card>
  );
}
