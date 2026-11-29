// Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";

import { proofLabel } from "./proof.ts";

test("only a verified proof goes unlabelled", () => {
  assert.equal(proofLabel("exploited"), null);
  assert.equal(proofLabel("validated"), null);
  assert.equal(proofLabel("lead"), "lead, not validated");
  for (const missing of [undefined, null, "", "  "]) {
    assert.equal(proofLabel(missing), "unverified");
  }
});
