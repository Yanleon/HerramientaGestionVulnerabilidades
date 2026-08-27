import { severityLabels } from "../../utils/constants";
import { Badge } from "./Badge";

export function SeverityBadge({ severity = "info" }) {
  const key = String(severity || "info").toLowerCase();
  return <Badge tone={key}>{severityLabels[key] || key}</Badge>;
}
