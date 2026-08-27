export function buildChartTheme() {
  const grafana = {
    panel: "#111827",
    panelAlt: "#0B1220",
    grid: "rgba(148, 163, 184, 0.16)",
    axis: "#94A3B8",
    text: "#E5E7EB",
    muted: "#9CA3AF",
    cyan: "#56A3FF",
    green: "#73BF69",
    yellow: "#F2CC0C",
    orange: "#FF9830",
    red: "#F2495C",
    purple: "#B877D9",
    blue: "#5794F2",
  };

  return {
    panel: grafana.panel,
    panelAlt: grafana.panelAlt,
    tooltip: {
      contentStyle: {
        background: "rgba(10, 15, 25, 0.96)",
        border: "1px solid rgba(148, 163, 184, 0.22)",
        borderRadius: "6px",
        color: grafana.text,
        fontSize: "12px",
        boxShadow: "0 12px 30px rgba(0, 0, 0, 0.42)",
        fontVariantNumeric: "tabular-nums",
        padding: "8px 10px",
      },
      labelStyle: {
        color: grafana.muted,
        fontWeight: 600,
        marginBottom: 4,
      },
      itemStyle: {
        color: grafana.text,
      },
    },
    grid: {
      strokeDasharray: "2 4",
      stroke: grafana.grid,
    },
    axis: {
      tick: { fill: grafana.axis, fontSize: 11, fontWeight: 500 },
      axisLine: { stroke: "rgba(148, 163, 184, 0.24)" },
    },
    colors: {
      severity: {
        critical: grafana.red,
        high: grafana.orange,
        medium: grafana.yellow,
        low: grafana.green,
        info: grafana.blue,
      },
      status: {
        open: grafana.orange,
        triaged: grafana.blue,
        fixed: grafana.green,
        accepted: grafana.purple,
        false_positive: grafana.muted,
      },
      accent: grafana.cyan,
      accentHover: "#8AB8FF",
      warning: grafana.yellow,
      danger: grafana.red,
      series: [grafana.cyan, grafana.green, grafana.yellow, grafana.orange, grafana.red, grafana.purple, grafana.blue],
    },
  };
}
