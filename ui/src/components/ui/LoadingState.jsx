export function LoadingState({ label = "Cargando información" }) {
  return (
    <div className="ui-loading-state" role="status" aria-live="polite">
      <div className="ui-loading-state__spinner" aria-hidden="true" />
      <p>{label}</p>
    </div>
  );
}
