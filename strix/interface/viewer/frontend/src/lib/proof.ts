// Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.

/**
 * The label a tool card puts beside a report's severity, or null when the proof was verified.
 * A card with no recorded status (an older transcript, a dependency report, a call still running)
 * is unverified: it must never read as a validated finding.
 */
export function proofLabel(proofStatus: unknown): "lead, not validated" | "unverified" | null {
  const status = String(proofStatus ?? "").trim().toLowerCase();
  if (status === "exploited") return null;
  return status === "" ? "unverified" : "lead, not validated";
}
