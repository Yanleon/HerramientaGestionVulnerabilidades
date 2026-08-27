import { createPortal } from "react-dom";

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = "Confirmar",
  cancelLabel = "Cancelar",
  tone = "danger",
  loading = false,
  children,
  onConfirm,
  onCancel,
}) {
  if (!open || typeof document === "undefined") {
    return null;
  }

  return createPortal(
    <div className="modal-overlay confirm-dialog-overlay" onMouseDown={onCancel}>
      <div className="modal confirm-dialog" onMouseDown={(event) => event.stopPropagation()}>
        <div className="confirm-dialog-header">
          <div className={`confirm-dialog-icon confirm-dialog-icon--${tone}`}>
            {tone === "danger" ? "!" : "i"}
          </div>
          <div>
            <h3>{title}</h3>
            {description && <p>{description}</p>}
          </div>
        </div>
        {children && <div className="confirm-dialog-body">{children}</div>}
        <div className="confirm-dialog-footer">
          <button className="btn btn-ghost" type="button" disabled={loading} onClick={onCancel}>
            {cancelLabel}
          </button>
          <button
            className={tone === "danger" ? "btn btn-danger" : "btn btn-primary"}
            type="button"
            disabled={loading}
            onClick={onConfirm}
          >
            {loading ? "Procesando..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}
