// Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";

import { coerceSeverity } from "./severity.ts";

test("an informational lead stays info", () => {
  assert.equal(coerceSeverity("info", true), "info");
  assert.equal(coerceSeverity(" Informational ", true), "info");
  assert.equal(coerceSeverity("critical", true), "critical");
});

test("validated and unrecognized severities keep the four buckets", () => {
  assert.equal(coerceSeverity("info"), "low");
  assert.equal(coerceSeverity("bogus", true), "low");
  assert.equal(coerceSeverity("High"), "high");
});
