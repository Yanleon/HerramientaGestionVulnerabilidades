export function Card({ title, subtitle, action, className = "", children }) {
  return (
    <section className={["ui-card", className].filter(Boolean).join(" ")}>
      {(title || subtitle || action) && (
        <header className="ui-card__header">
          <div>
            {title ? <h3 className="ui-card__title">{title}</h3> : null}
            {subtitle ? <p className="ui-card__subtitle">{subtitle}</p> : null}
          </div>
          {action ? <div className="ui-card__action">{action}</div> : null}
        </header>
      )}
      <div className="ui-card__body">{children}</div>
    </section>
  );
}
