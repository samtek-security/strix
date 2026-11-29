// Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
import type { VulnerabilitySeverity } from "@/types/issues";

const BUCKETS: VulnerabilitySeverity[] = ["critical", "high", "medium", "low"];

// A validated finding has no info bucket in the shared UI and reads as low, as anything unrecognized
// does. A lead keeps info: reading it as low would overstate what was claimed.
export function coerceSeverity(raw: unknown, lead = false): VulnerabilitySeverity {
  const s = String(raw ?? "").toLowerCase().trim();
  if (lead && (s === "info" || s === "informational")) return "info";
  return (BUCKETS as string[]).includes(s) ? (s as VulnerabilitySeverity) : "low";
}
