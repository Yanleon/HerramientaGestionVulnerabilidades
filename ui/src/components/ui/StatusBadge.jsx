import { statusLabels } from "../../utils/constants";
import { Badge } from "./Badge";

const toneByStatus = {
  open: "critical",
  triaged: "warning",
  accepted: "info",
  fixed: "success",
  false_positive: "low",
};

export function StatusBadge({ status = "open" }) {
  const key = String(status || "open").toLowerCase();
  return <Badge tone={toneByStatus[key] || "neutral"}>{statusLabels[key] || key}</Badge>;
}
