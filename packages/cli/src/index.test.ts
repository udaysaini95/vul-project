import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { main } from "./index.js";

test("CLI scan returns exit code 1 (BLOCK) on sample-vulnerable-api", async () => {
    const fixturePath = path.resolve(
        process.cwd(),
        "../../benchmarks/fixtures/sample-vulnerable-api",
    );
    const exitCode = await main(["scan", "--full", "--path", fixturePath]);
    assert.equal(exitCode, 1);
});