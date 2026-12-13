import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { RouteNode } from "@proofgate/types";
import type { LoadedSourceFile } from "../../adapters/ts-program.js";
import { buildFunctionCFG, isTargetAuthenticated } from "../cfg-builder.js";
import type { RepoCallGraph } from "../../indexers/call-graph.js";

export interface HygieneHit {
    cwe: string;
    category: "missing_auth" | "secret" | "config" | "idor_hint";
    title: string;
    filePath: string;
    line: number;
    symbolName: string;
    evidence: string[];
    remediationHint: string;
    needsHumanReview?: boolean;
}

const SECRET_PATTERNS: Array<{ id: string; regex: RegExp; hint: string }> = [
    { id: "aws-access-key", regex: /AKIA[0-9A-Z]{16}/, hint: "Move AWS key to environment variables." },
    { id: "stripe-live-key", regex: /sk_live_[0-9a-zA-Z]{16,}/, hint: "Rotate Stripe secret key and load from env." },
    { id: "github-token", regex: /ghp_[0-9a-zA-Z]{20,}/, hint: "Revoke GitHub PAT and store in secret manager." },
    { id: "google-api-key", regex: /AIza[0-9A-Za-z\-_]{30,}/, hint: "Restrict Google API key and move out of source." },
    {
        id: "hardcoded-secret-assign",
        regex: /(?:jwt_?secret|api_?secret|db_?password|private_?key)\s*[:=]\s*["'`]([^"'`\s]{10,})["'`]/i,
        hint: "Replace hardcoded credential with process.env lookup.",
    },
];

const PUBLIC_ROUTE_ALLOWLIST = [
    "/health",
    "/ping",
    "/login",
    "/signin",
    "/signup",
    "/register",
    "/forgot",
    "/reset",
    "/logout",
    "/webhook",
    "/public",
];

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export function shannonEntropy(str: string): number {
    if (str.length === 0) return 0;
    const freq = new Map<string, number>();
    for (const ch of str) freq.set(ch, (freq.get(ch) ?? 0) + 1);
    let entropy = 0;
    for (const count of freq.values()) {
        const p = count / str.length;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}

export function scanHygieneAndAuthRules(
    repoRoot: string,
    sourceFiles: LoadedSourceFile[],
    routes: RouteNode[],
    callGraph: RepoCallGraph,
): HygieneHit[] {
    const hits: HygieneHit[] = [];

    // 1. Secrets, log leaks, and unsafe CORS/cookie config per source file
    for (const loaded of sourceFiles) {
        const sf = loaded.sourceFile;
        const lines = sf.getFullText().split(/\r?\n/);

        lines.forEach((lineText, idx) => {
            const lineNum = idx + 1;
            for (const pat of SECRET_PATTERNS) {
                const match = lineText.match(pat.regex);
                if (match) {
                    const secretSample = match[1] ?? match[0];
                    if (shannonEntropy(secretSample) >= 2.5) {
                        hits.push({
                            cwe: "CWE-798",
                            category: "secret",
                            title: `Hardcoded credential detected (${pat.id})`,
                            filePath: loaded.filePath,
                            line: lineNum,
                            symbolName: pat.id,
                            evidence: [`Matched high-entropy secret pattern (${pat.id})`],
                            remediationHint: pat.hint,
                        });
                    }
                }
            }

            if (
                /(console\.log|logger\.\w+)\s*\(.*(authorization|password|token|secret)/i.test(
                    lineText,
                )
            ) {
                hits.push({
                    cwe: "CWE-532",
                    category: "config",
                    title: "Sensitive credential/header logged to output stream",
                    filePath: loaded.filePath,
                    line: lineNum,
                    symbolName: "sensitiveLog",
                    evidence: [lineText.trim()],
                    remediationHint: "Redact tokens, passwords, and authorization headers before logging.",
                });
            }
        });

        // AST check for `cors({ origin: '*', credentials: true })` and `httpOnly: false`
        function visitConfig(node: ts.Node): void {
            if (ts.isCallExpression(node) && node.expression.getText(sf).toLowerCase() === "cors") {
                const argText = node.arguments[0]?.getText(sf) ?? "";
                if (argText.includes("*") && /credentials\s*:\s*true/i.test(argText)) {
                    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
                    hits.push({
                        cwe: "CWE-942",
                        category: "config",
                        title: "Permissive CORS wildcard combined with credentials: true",
                        filePath: loaded.filePath,
                        line,
                        symbolName: "cors",
                        evidence: [argText],
                        remediationHint: "Specify an explicit origin allow-list when credentials: true is set.",
                    });
                }
            }
            if (
                ts.isPropertyAssignment(node) &&
                node.name.getText(sf) === "httpOnly" &&
                node.initializer.getText(sf) === "false"
            ) {
                const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
                hits.push({
                    cwe: "CWE-1004",
                    category: "config",
                    title: "Cookie set with httpOnly: false",
                    filePath: loaded.filePath,
                    line,
                    symbolName: "httpOnly",
                    evidence: [node.getText(sf)],
                    remediationHint: "Set httpOnly: true on session/auth cookies to block XSS theft.",
                });
            }
            ts.forEachChild(node, visitConfig);
        }
        visitConfig(sf);
    }

    // 2. Dockerfile root-user check (if present)
    const dockerfilePath = path.join(repoRoot, "Dockerfile");
    if (fs.existsSync(dockerfilePath)) {
        try {
            const df = fs.readFileSync(dockerfilePath, "utf8");
            const userLines = df.split(/\r?\n/).filter((l) => /^\s*USER\s+/i.test(l));
            const lastUser = userLines[userLines.length - 1] ?? "";
            if (userLines.length === 0 || /\broot\b/i.test(lastUser)) {
                hits.push({
                    cwe: "CWE-250",
                    category: "config",
                    title: "Container runs as root user in Dockerfile",
                    filePath: "Dockerfile",
                    line: 1,
                    symbolName: "Dockerfile",
                    evidence: ["No non-root USER instruction found in Dockerfile"],
                    remediationHint: "Add `USER node` (or a non-root user) before CMD/ENTRYPOINT.",
                });
            }
        } catch {
            // Ignore unreadable Dockerfile
        }
    }

    // 3. Missing Authentication & IDOR Hints on discovered Express/Next.js routes
    for (const route of routes) {
        const lowerPath = route.path.toLowerCase();
        const isPublicAllow = PUBLIC_ROUTE_ALLOWLIST.some((p) => lowerPath.includes(p));
        if (isPublicAllow) continue;

        const handlerFn = callGraph.functions.get(route.handlerId);
        let cfgGuarded = false;
        if (handlerFn) {
            const cfg = buildFunctionCFG(handlerFn.node, handlerFn.sourceFile, route.guards.length > 0);
            const lastPos = handlerFn.node.getEnd() - 1;
            cfgGuarded = isTargetAuthenticated(cfg, lastPos, handlerFn.sourceFile);
        }

        const hasAuth = route.guards.length > 0 || cfgGuarded;
        const isSensitive =
            MUTATING_METHODS.has(route.method) ||
            route.framework === "nextjs_server_action" ||
            /(admin|user|order|billing|report|account|payment)/i.test(route.path);

        if (!hasAuth && isSensitive) {
            hits.push({
                cwe: "CWE-306",
                category: "missing_auth",
                title: `Missing authentication on ${route.method} ${route.path}`,
                filePath: route.location.filePath,
                line: route.location.startLine,
                symbolName: route.handlerId,
                evidence: [
                    `Route ${route.method} ${route.path} has 0 middleware or early-return auth guards`,
                ],
                remediationHint: "Attach auth middleware or verify session before executing handler logic.",
            });
        } else if (hasAuth && handlerFn) {
            const bodyText = handlerFn.node.getText(handlerFn.sourceFile);
            if (
                /req\.params\.id\b/.test(bodyText) &&
                /\.(findById|findUnique|findOne|delete|update)\b/.test(bodyText) &&
                !/(req\.user|session\.user|ownerId|userId)/.test(bodyText)
            ) {
                hits.push({
                    cwe: "CWE-639",
                    category: "idor_hint",
                    title: `Potential IDOR on ${route.method} ${route.path}`,
                    filePath: route.location.filePath,
                    line: route.location.startLine,
                    symbolName: route.handlerId,
                    evidence: ["Queries record by req.params.id without visible owner/userId predicate"],
                    remediationHint: "Verify record ownership (`where: { id, userId: req.user.id }`).",
                    needsHumanReview: true,
                });
            }
        }
    }

    return hits;
}