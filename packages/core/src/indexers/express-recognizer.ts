import ts from "typescript";
import type { GuardNode, RouteNode, SourceLocation } from "@proofgate/types";
import {
    toPosixRelative,
    type ResilientProgramContext,
} from "../adapters/ts-program.js";

const HTTP_METHODS = new Set([
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "options",
    "head",
    "all",
]);

const DEFAULT_AUTH_PATTERNS = [
    "auth",
    "authenticate",
    "isauthenticated",
    "requireauth",
    "ensureauth",
    "verifyjwt",
    "verifytoken",
    "checkjwt",
    "checksession",
    "getsession",
    "protect",
    "guard",
    "passport",
];

interface RawRouteCall {
    receiverId: string;
    method: string;
    subPath: string;
    inlineGuards: GuardNode[];
    handlerId: string;
    orderIndex: number;
    location: SourceLocation;
}

interface RawUseCall {
    parentRouterId: string;
    prefix: string;
    guards: GuardNode[];
    mountedRouterIds: string[];
    orderIndex: number;
    location: SourceLocation;
}

export interface ExpressIndexResult {
    routes: RouteNode[];
    warnings: string[];
}

function getLocation(
    sf: ts.SourceFile,
    node: ts.Node,
    repoRoot: string,
): SourceLocation {
    const start = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
    const end = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
    return {
        filePath: toPosixRelative(repoRoot, sf.fileName),
        startLine: start,
        endLine: end,
    };
}

/**
 * Resolve any identifier or property access across imports/aliases to its canonical declaration ID.
 * Example: `import { reportRouter } from './reports'` in app.ts resolves to the exact same ID
 * as `export const reportRouter = Router()` in reports.ts.
 */
function resolveCanonicalSymbolId(
    node: ts.Node,
    checker: ts.TypeChecker,
    repoRoot: string,
): string | null {
    try {
        let symbol = checker.getSymbolAtLocation(node);
        if (!symbol) return null;

        if ((symbol.flags & ts.SymbolFlags.Alias) !== 0) {
            symbol = checker.getAliasedSymbol(symbol);
        }

        const decl = symbol.valueDeclaration ?? symbol.declarations?.[0];
        if (!decl) return null;

        const sf = decl.getSourceFile();
        const relPath = toPosixRelative(repoRoot, sf.fileName);
        return `${relPath}#${symbol.getName()}@${decl.getStart(sf)}`;
    } catch {
        return null;
    }
}

function getReadableName(node: ts.Node): string {
    if (ts.isIdentifier(node)) return node.text;
    if (ts.isPropertyAccessExpression(node)) {
        return `${getReadableName(node.expression)}.${node.name.text}`;
    }
    if (ts.isCallExpression(node)) {
        return getReadableName(node.expression);
    }
    return "anonymous";
}

function matchesAuthGuard(name: string, customAuthGuards: string[]): boolean {
    const lower = name.toLowerCase();
    const patterns = [
        ...DEFAULT_AUTH_PATTERNS,
        ...customAuthGuards.map((g) => g.toLowerCase()),
    ];
    return patterns.some((pattern) => lower.includes(pattern));
}

function flattenArgs(args: readonly ts.Expression[]): ts.Expression[] {
    const flat: ts.Expression[] = [];
    for (const arg of args) {
        if (ts.isArrayLiteralExpression(arg)) {
            flat.push(...arg.elements);
        } else {
            flat.push(arg);
        }
    }
    return flat;
}

export function joinRoutePaths(prefix: string, subPath: string): string {
    const cleanPrefix = prefix === "/" ? "" : prefix.replace(/\/+$/, "");
    const cleanSub = subPath.startsWith("/") ? subPath : `/${subPath}`;
    const combined = `${cleanPrefix}${cleanSub}`.replace(/\/+/g, "/");
    if (combined.length > 1 && combined.endsWith("/")) {
        return combined.slice(0, -1);
    }
    return combined || "/";
}

function isStringLiteralLike(node: ts.Expression): string | null {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        return node.text;
    }
    return null;
}

/**
 * 2-Pass Express Route & Middleware-Order Indexer.
 * Pass 1: Collects raw routes and `.use()` calls with statement orderIndex across all files.
 * Pass 2: Resolves cross-file router mounts and propagates auth guards respecting orderIndex.
 */
export function extractExpressRoutes(
    ctx: ResilientProgramContext,
    customAuthGuards: string[] = [],
): ExpressIndexResult {
    const rawRoutes: RawRouteCall[] = [];
    const rawUses: RawUseCall[] = [];
    const routerIdsWithRoutes = new Set<string>();
    const warnings: string[] = [];

    let orderCounter = 0;

    // --- PASS 1: Visit all source files in deterministic order ---
    for (const loaded of ctx.sourceFiles) {
        const sf = loaded.sourceFile;

        function visit(node: ts.Node): void {
            if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
                const method = node.expression.name.text.toLowerCase();
                const receiverNode = node.expression.expression;

                // Handle chained `router.route("/items").get(h1).post(h2)`
                let targetReceiverNode: ts.Node = receiverNode;
                let chainedRoutePath: string | null = null;
                let currentExpr: ts.Expression = receiverNode;

                while (
                    ts.isCallExpression(currentExpr) &&
                    ts.isPropertyAccessExpression(currentExpr.expression)
                ) {
                    const innerMethod = currentExpr.expression.name.text.toLowerCase();
                    if (innerMethod === "route" && currentExpr.arguments[0]) {
                        chainedRoutePath = isStringLiteralLike(currentExpr.arguments[0]);
                        targetReceiverNode = currentExpr.expression.expression;
                        break;
                    }
                    currentExpr = currentExpr.expression.expression;
                }

                const receiverId =
                    resolveCanonicalSymbolId(targetReceiverNode, ctx.checker, ctx.repoRoot) ??
                    `${loaded.filePath}#${getReadableName(targetReceiverNode)}`;

                const loc = getLocation(sf, node, ctx.repoRoot);
                const currentOrder = orderCounter++;

                if (HTTP_METHODS.has(method)) {
                    const args = flattenArgs(node.arguments);
                    let subPath = chainedRoutePath ?? "/";
                    let handlerStartIdx = 0;

                    if (!chainedRoutePath && args[0]) {
                        const maybePath = isStringLiteralLike(args[0]);
                        if (maybePath !== null) {
                            subPath = maybePath;
                            handlerStartIdx = 1;
                        }
                    }

                    const fnArgs = args.slice(handlerStartIdx);
                    if (fnArgs.length > 0) {
                        const inlineGuards: GuardNode[] = [];
                        for (let i = 0; i < fnArgs.length - 1; i++) {
                            const mwNode = fnArgs[i]!;
                            const mwName = getReadableName(mwNode);
                            if (matchesAuthGuard(mwName, customAuthGuards)) {
                                inlineGuards.push({
                                    name: mwName,
                                    kind: "middleware",
                                    orderIndex: currentOrder,
                                    location: getLocation(sf, mwNode, ctx.repoRoot),
                                });
                            }
                        }

                        const finalHandler = fnArgs[fnArgs.length - 1]!;
                        const handlerId =
                            resolveCanonicalSymbolId(finalHandler, ctx.checker, ctx.repoRoot) ??
                            `${loaded.filePath}#${getReadableName(finalHandler)}@L${loc.startLine}`;

                        routerIdsWithRoutes.add(receiverId);
                        rawRoutes.push({
                            receiverId,
                            method: method.toUpperCase(),
                            subPath,
                            inlineGuards,
                            handlerId,
                            orderIndex: currentOrder,
                            location: loc,
                        });
                    }
                } else if (method === "use") {
                    const args = flattenArgs(node.arguments);
                    let prefix = "/";
                    let argIdx = 0;

                    if (args[0]) {
                        const maybePrefix = isStringLiteralLike(args[0]);
                        if (maybePrefix !== null) {
                            prefix = maybePrefix;
                            argIdx = 1;
                        }
                    }

                    const guards: GuardNode[] = [];
                    const mountedRouterIds: string[] = [];

                    for (let i = argIdx; i < args.length; i++) {
                        const arg = args[i]!;
                        const argName = getReadableName(arg);
                        const argSymbolId = resolveCanonicalSymbolId(
                            arg,
                            ctx.checker,
                            ctx.repoRoot,
                        );

                        if (matchesAuthGuard(argName, customAuthGuards)) {
                            guards.push({
                                name: argName,
                                kind: "middleware",
                                orderIndex: currentOrder,
                                location: getLocation(sf, arg, ctx.repoRoot),
                            });
                        } else if (argSymbolId) {
                            // Record potential mounted sub-router; verified in Pass 2
                            mountedRouterIds.push(argSymbolId);
                        }
                    }

                    rawUses.push({
                        parentRouterId: receiverId,
                        prefix,
                        guards,
                        mountedRouterIds,
                        orderIndex: currentOrder,
                        location: loc,
                    });
                }
            }

            ts.forEachChild(node, visit);
        }

        visit(sf);
    }

    // --- PASS 2: Resolve router mounts & middleware statement order ---
    const usesByParent = new Map<string, RawUseCall[]>();
    const mountedTargets = new Set<string>();

    for (const useCall of rawUses) {
        // Keep only mounted IDs that actually own routes or child mounts
        const validMounts = useCall.mountedRouterIds.filter(
            (id) =>
                routerIdsWithRoutes.has(id) ||
                rawUses.some((u) => u.parentRouterId === id),
        );
        useCall.mountedRouterIds = validMounts;
        for (const m of validMounts) mountedTargets.add(m);

        const list = usesByParent.get(useCall.parentRouterId) ?? [];
        list.push(useCall);
        usesByParent.set(useCall.parentRouterId, list);
    }

    const routesByReceiver = new Map<string, RawRouteCall[]>();
    for (const r of rawRoutes) {
        const list = routesByReceiver.get(r.receiverId) ?? [];
        list.push(r);
        routesByReceiver.set(r.receiverId, list);
    }

    // Root routers are routers/apps not mounted inside another parent router
    const allRouterIds = new Set([
        ...routesByReceiver.keys(),
        ...usesByParent.keys(),
    ]);
    const rootRouterIds = [...allRouterIds].filter((id) => !mountedTargets.has(id));

    // If everything is cyclic (no clean root), fall back to all routers safely
    const startRouters = rootRouterIds.length > 0 ? rootRouterIds : [...allRouterIds];
    const resolvedRoutes: RouteNode[] = [];
    const seenRouteKeys = new Set<string>();

    function traverseRouter(
        routerId: string,
        currentPrefix: string,
        inheritedGuards: GuardNode[],
        visitedRouters: Set<string>,
    ): void {
        if (visitedRouters.has(routerId)) {
            warnings.push(`Circular router mount detected at ${routerId}; skipping cycle.`);
            return;
        }

        const nextVisited = new Set(visitedRouters);
        nextVisited.add(routerId);

        // Combine `.use()` and route calls on THIS router sorted by statement orderIndex
        type TimelineEvent =
            | { kind: "use"; orderIndex: number; useCall: RawUseCall }
            | { kind: "route"; orderIndex: number; routeCall: RawRouteCall };

        const events: TimelineEvent[] = [];
        for (const u of usesByParent.get(routerId) ?? []) {
            events.push({ kind: "use", orderIndex: u.orderIndex, useCall: u });
        }
        for (const r of routesByReceiver.get(routerId) ?? []) {
            events.push({ kind: "route", orderIndex: r.orderIndex, routeCall: r });
        }
        events.sort((a, b) => a.orderIndex - b.orderIndex);

        const activeRouterGuards: GuardNode[] = [...inheritedGuards];

        for (const ev of events) {
            if (ev.kind === "use") {
                const u = ev.useCall;
                if (u.mountedRouterIds.length === 0) {
                    // Global middleware on this router applies to all SUBSEQUENT routes/mounts
                    if (u.prefix === "/" && u.guards.length > 0) {
                        activeRouterGuards.push(...u.guards);
                    }
                } else {
                    // Mount child router with prefix + active guards + inline mount guards
                    const mountPrefix = joinRoutePaths(currentPrefix, u.prefix);
                    const mountGuards = [...activeRouterGuards, ...u.guards];
                    for (const childId of u.mountedRouterIds) {
                        traverseRouter(childId, mountPrefix, mountGuards, nextVisited);
                    }
                }
            } else {
                const r = ev.routeCall;
                const fullPath = joinRoutePaths(currentPrefix, r.subPath);
                const allGuards = [...activeRouterGuards, ...r.inlineGuards];
                const routeKey = `${r.method}:${fullPath}:${r.location.filePath}:${r.location.startLine}`;

                if (!seenRouteKeys.has(routeKey)) {
                    seenRouteKeys.add(routeKey);
                    resolvedRoutes.push({
                        id: routeKey,
                        framework: "express",
                        method: r.method,
                        path: fullPath,
                        handlerId: r.handlerId,
                        guards: allGuards,
                        orderIndex: r.orderIndex,
                        location: r.location,
                    });
                }
            }
        }
    }

    for (const rootId of startRouters) {
        traverseRouter(rootId, "/", [], new Set());
    }

    return { routes: resolvedRoutes, warnings };
}