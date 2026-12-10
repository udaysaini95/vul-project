import test from "node:test";
import assert from "node:assert/strict";
import { joinTaint, FindingSchema } from "./index.js";

test("joinTaint computes lattice least upper bound", () => {
  assert.equal(joinTaint("UNTAINTED", "SANITIZED"), "SANITIZED");
  assert.equal(joinTaint("SANITIZED", "UNKNOWN"), "UNKNOWN");
  assert.equal(joinTaint("UNKNOWN", "TAINTED"), "TAINTED");
});

test("FindingSchema parses valid finding contract", () => {
  const parsed = FindingSchema.parse({
    id: "PG-1",
    cwe: "CWE-89",
    title: "SQLi",
    severity: "CRITICAL",
    cvssScore: 9.1,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    status: "newly_introduced",
    filePath: "src/db.ts",
    startLine: 10,
    endLine: 12,
    symbolName: "getOrders",
    astHash: "abc123",
    attackPath: [],
    evidence: [],
    contextTrace: [],
    gateAction: "BLOCK",
    remediationHint: "Use parameterized query",
  });
  assert.equal(parsed.gateAction, "BLOCK");
});
