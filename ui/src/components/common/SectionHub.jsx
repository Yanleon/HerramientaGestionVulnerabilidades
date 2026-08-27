import { useNavigate } from "react-router-dom";
import { PageHeader } from "../ui/PageHeader";

export function SectionHub({ title, subtitle, items }) {
  const navigate = useNavigate();
  return (
    <section className="section-hub">
      <PageHeader title={title} subtitle={subtitle} />
      <div className="section-hub-grid">
        {items.map((item) => (
          <button
            key={item.to}
            type="button"
            className="section-hub-card"
            onClick={() => navigate(item.to)}
          >
            <span className="section-hub-card-icon" aria-hidden="true">
              {item.icon}
            </span>
            <span className="section-hub-card-body">
              <span className="section-hub-card-title">{item.title}</span>
              <span className="section-hub-card-desc">{item.description}</span>
            </span>
            <svg
              className="section-hub-card-arrow"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M7 17 17 7M9 7h8v8" />
            </svg>
          </button>
        ))}
      </div>
    </section>
  );
}
