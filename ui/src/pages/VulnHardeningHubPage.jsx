import { SectionHub } from "../components/common/SectionHub";

const FindingsIcon = (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M12 3l7 3v5c0 4.4-3 8.4-7 10-4-1.6-7-5.6-7-10V6l7-3Z" />
    <path d="M9 12h6" />
  </svg>
);

const AssetsIcon = (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <rect x="3" y="5" width="18" height="6" rx="2" />
    <rect x="3" y="13" width="18" height="6" rx="2" />
  </svg>
);

const ScansIcon = (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <circle cx="12" cy="12" r="8" />
    <path d="M12 8v4l3 2" />
  </svg>
);

export default function VulnHardeningHubPage() {
  return (
    <SectionHub
      title="Hallazgos"
      subtitle="Selecciona un item para visualizarlo"
      items={[
        {
          to: "/findings",
          title: "Hallazgos",
          description: "Gestiona y prioriza las vulnerabilidades detectadas",
          icon: FindingsIcon,
        },
        {
          to: "/assets",
          title: "Activos",
          description: "Visualiza y clasifica los activos tecnológicos",
          icon: AssetsIcon,
        },
        {
          to: "/scans",
          title: "Escaneos",
          description: "Consulta el historial y estado de los escaneos",
          icon: ScansIcon,
        },
      ]}
    />
  );
}
