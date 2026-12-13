import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createResilientProgram } from "../adapters/ts-program.js";
import {
    extractNextJsRoutes,
    filePathToNextRoutePath,
} from "./nextjs-recognizer.js";

test("maps App Router file paths and detects session-guarded vs unprotected handlers", () => {
    assert.equal(
        filePathToNextRoutePath("src/app/(admin)/api/orders/[id]/route.ts"),
        "/api/orders/[id]",
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-next-"));
    try {
        const routeDir = path.join(tmpDir, "src", "app", "api", "orders", "[id]");
        fs.mkdirSync(routeDir, { recursive: true });
        fs.writeFileSync(
            path.join(routeDir, "route.ts"),
            `async function getServerSession() { return null; }
       export async function GET() {
         const session = await getServerSession();
         return Response.json({ ok: !!session });
       }
       export async function POST(req: Request) {
         return Response.json({ created: true });
       }`,
        );

        const ctx = createResilientProgram(tmpDir);
        const { routes } = extractNextJsRoutes(ctx);

        const getRoute = routes.find((r) => r.method === "GET");
        const postRoute = routes.find((r) => r.method === "POST");

        assert.equal(getRoute?.path, "/api/orders/[id]");
        assert.equal(getRoute?.guards.length, 1);

        assert.equal(postRoute?.path, "/api/orders/[id]");
        assert.equal(postRoute?.guards.length, 0);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test("detects file-level and inline 'use server' actions", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-actions-"));
    try {
        fs.mkdirSync(path.join(tmpDir, "actions"), { recursive: true });
        fs.writeFileSync(
            path.join(tmpDir, "actions", "billing.ts"),
            `"use server";
       async function auth() { return { userId: "1" }; }
       export async function refundOrder(id: string) {
         const session = await auth();
         return { id, session };
       }
       export async function dangerousDelete(id: string) {
         return { deleted: id };
       }`,
        );

        fs.writeFileSync(
            path.join(tmpDir, "inline.ts"),
            `export async function quickUpdate(data: string) {
         "use server";
         return data;
       }`,
        );

        const ctx = createResilientProgram(tmpDir);
        const { routes } = extractNextJsRoutes(ctx);

        const refund = routes.find((r) => r.path === "server-action:refundOrder");
        const del = routes.find((r) => r.path === "server-action:dangerousDelete");
        const quick = routes.find((r) => r.path === "server-action:quickUpdate");

        assert.equal(refund?.guards.length, 1);
        assert.equal(del?.guards.length, 0);
        assert.equal(quick?.framework, "nextjs_server_action");
        assert.equal(quick?.guards.length, 0);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});