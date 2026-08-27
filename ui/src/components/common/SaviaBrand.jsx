export function SaviaOwlMark({ size = "md" }) {
  return (
    <span className={`savia-owl savia-owl--${size}`} aria-hidden="true">
      <svg width="24" height="24" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M7 8 L12 14" stroke="#fff" strokeWidth="2" strokeLinecap="round" />
        <path d="M25 8 L20 14" stroke="#fff" strokeWidth="2" strokeLinecap="round" />
        <circle cx="16" cy="18" r="11" fill="#fff" fillOpacity="0.12" />
        <circle cx="11" cy="17" r="4.4" fill="#fff" />
        <circle cx="21" cy="17" r="4.4" fill="#fff" />
        <circle cx="11" cy="17" r="1.7" fill="#5b21b6" />
        <circle cx="21" cy="17" r="1.7" fill="#5b21b6" />
        <path d="M14.5 21.5 L16 24 L17.5 21.5Z" fill="#fbbf24" />
      </svg>
    </span>
  );
}

export function SaviaWordmark({ size = "md" }) {
  return (
    <span className={`savia-wordmark savia-wordmark--${size}`}>
      SAV<span className="savia-wordmark-accent">IA</span>
    </span>
  );
}

export function SaviaBrand({ size = "md", className = "", logoDataUrl = "", name = "" }) {
  return (
    <span className={`savia-brand ${className}`}>
      {logoDataUrl ? (
        <img className={`savia-owl savia-owl--${size} savia-owl--custom`} src={logoDataUrl} alt={name || "Logo"} />
      ) : (
        <SaviaOwlMark size={size} />
      )}
      {name ? (
        <span className={`savia-wordmark savia-wordmark--${size}`}>{name}</span>
      ) : (
        <SaviaWordmark size={size} />
      )}
    </span>
  );
}
