import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createResilientProgram } from "../adapters/ts-program.js";
import { buildCallGraph, computeTarjanSCC } from "./call-graph.js";

test("links cross-file calls in sample-vulnerable-api in bottom-up SCC order", () => {
    const fixtureRoot = path.resolve(
        process.cwd(),
        "../../benchmarks/fixtures/sample-vulnerable-api",
    );
    const ctx = createResilientProgram(fixtureRoot);
    const graph = buildCallGraph(ctx);

    const handlerFn = [...graph.functions.values()].find((f) => f.name === "handleGetReports");
    const reportFn = [...graph.functions.values()].find((f) => f.name === "getOrdersReport");
    const rawFn = [...graph.functions.values()].find((f) => f.name === "rawQuery");

    assert.ok(handlerFn && reportFn && rawFn);
    assert.ok(graph.callees.get(handlerFn.id)?.has(reportFn.id));
    assert.ok(graph.callees.get(reportFn.id)?.has(rawFn.id));
    assert.ok(graph.callers.get(rawFn.id)?.has(reportFn.id));

    // Verify bottom-up order: rawQuery must appear before getOrdersReport before handleGetReports
    const flatOrder = graph.sccsBottomUp.flat();
    assert.ok(flatOrder.indexOf(rawFn.id) < flatOrder.indexOf(reportFn.id));
    assert.ok(flatOrder.indexOf(reportFn.id) < flatOrder.indexOf(handlerFn.id));
});

test("Tarjan SCC groups mutual recursion into a single component without infinite loops", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-scc-"));
    try {
        fs.writeFileSync(
            path.join(tmpDir, "rec.ts"),
            `export function ping(n: number): number { return n <= 0 ? 0 : pong(n - 1); }
       export function pong(n: number): number { return ping(n - 1); }
       export function entry() { return ping(5); }`,
        );

        const ctx = createResilientProgram(tmpDir);
        const graph = buildCallGraph(ctx);

        const ping = [...graph.functions.values()].find((f) => f.name === "ping")!;
        const pong = [...graph.functions.values()].find((f) => f.name === "pong")!;
        const entry = [...graph.functions.values()].find((f) => f.name === "entry")!;

        const cycleScc = graph.sccsBottomUp.find((c) => c.includes(ping.id));
        assert.ok(cycleScc?.includes(pong.id), "ping and pong must share one SCC");

        const entryIdx = graph.sccsBottomUp.findIndex((c) => c.includes(entry.id));
        const cycleIdx = graph.sccsBottomUp.findIndex((c) => c.includes(ping.id));
        assert.ok(cycleIdx < entryIdx, "Cycle SCC must be processed before caller entry()");
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test("computeTarjanSCC handles disconnected graph", () => {
    const adj = new Map<string, Set<string>>([
        ["a", new Set(["b"])],
        ["b", new Set()],
        ["c", new Set()],
    ]);
    const sccs = computeTarjanSCC(["a", "b", "c"], adj);
    assert.equal(sccs.length, 3);
});