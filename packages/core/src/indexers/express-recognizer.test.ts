import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createResilientProgram } from "../adapters/ts-program.js";
import { extractExpressRoutes } from "./express-recognizer.js";

test("resolves cross-file Express router mounts and enforces middleware statement order", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-express-"));
    try {
        fs.mkdirSync(path.join(tmpDir, "routes"), { recursive: true });

        fs.writeFileSync(
            path.join(tmpDir, "auth.ts"),
            `export function requireAuth(_req: any, _res: any, next: any) { next(); }\n`,
        );

        fs.writeFileSync(
            path.join(tmpDir, "routes", "reports.ts"),
            `import { requireAuth } from "../auth.js";
       const router: any = { get: () => {}, post: () => {}, route: () => ({ get: () => ({ post: () => {} }) }) };
       router.get("/summary", function getSummary() {});
       router.route("/export").get([requireAuth], function exportCsv() {});
       export { router as reportRouter };`,
        );

        fs.writeFileSync(
            path.join(tmpDir, "routes", "billing.ts"),
            `const billingRouter: any = { post: () => {} };
       billingRouter.post("/charge", function chargeCard() {});
       export default billingRouter;`,
        );

        fs.writeFileSync(
            path.join(tmpDir, "app.ts"),
            `import { requireAuth } from "./auth.js";
       import { reportRouter } from "./routes/reports.js";
       import billingRouter from "./routes/billing.js";
       const app: any = { use: () => {}, get: () => {} };
       app.use("/api/reports", reportRouter);   // BEFORE requireAuth -> /summary is UNPROTECTED!
       app.use(requireAuth);
       app.use("/api/billing", billingRouter);  // AFTER requireAuth -> PROTECTED!`,
        );

        const ctx = createResilientProgram(tmpDir);
        const { routes, warnings } = extractExpressRoutes(ctx);

        assert.equal(warnings.length, 0);

        const summary = routes.find((r) => r.path === "/api/reports/summary");
        const exportRoute = routes.find((r) => r.path === "/api/reports/export");
        const charge = routes.find((r) => r.path === "/api/billing/charge");

        assert.ok(summary, "Expected /api/reports/summary");
        assert.equal(summary.guards.length, 0, "Summary mounted before requireAuth must have 0 guards");

        assert.ok(exportRoute, "Expected chained /api/reports/export");
        assert.equal(exportRoute.guards.length, 1, "Export has inline [requireAuth]");

        assert.ok(charge, "Expected /api/billing/charge");
        assert.equal(charge.guards.length, 1, "Billing mounted after requireAuth must inherit guard");
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test("handles circular router mounts without infinite recursion", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-cycle-"));
    try {
        fs.writeFileSync(
            path.join(tmpDir, "cycle.ts"),
            `const r1: any = { use: () => {}, get: () => {} };
       const r2: any = { use: () => {}, get: () => {} };
       r1.use("/a", r2);
       r2.use("/b", r1);
       r2.get("/ping", function ping() {});`,
        );

        const ctx = createResilientProgram(tmpDir);
        const { routes, warnings } = extractExpressRoutes(ctx);

        assert.ok(routes.length >= 1);
        assert.ok(warnings.some((w) => w.includes("Circular router mount")));
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});