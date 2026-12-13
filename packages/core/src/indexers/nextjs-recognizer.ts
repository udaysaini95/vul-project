import ts from "typescript";
import type { GuardNode, RouteNode, SourceLocation } from "@proofgate/types";
import type { ResilientProgramContext } from "../adapters/ts-program.js";

const NEXT_HTTP_METHODS = new Set([
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
]);

const DEFAULT_NEXT_AUTH_PATTERNS = [
    "getserversession",
    "getsession",
    "currentuser",
    "requireauth",
    "withauth",
    "verifyjwt",
    "verifytoken",
    "checkauth",
    "authenticate",
    "protect",
    "auth(",
    "auth.",
];

export interface NextJsIndexResult {
    routes: RouteNode[];
    warnings: string[];
}

function getLocation(
    sf: ts.SourceFile,
    node: ts.Node,
    filePath: string,
): SourceLocation {
    return {
        filePath,
        startLine: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
        endLine: sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1,
    };
}

function hasExportModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false;
    const mods = ts.getModifiers(node);
    return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function isUseServerDirective(stmt: ts.Statement): boolean {
    return (
        ts.isExpressionStatement(stmt) &&
        ts.isStringLiteral(stmt.expression) &&
        stmt.expression.text === "use server"
    );
}

/** Convert "src/app/(admin)/api/orders/[id]/route.ts" -> "/api/orders/[id]" */
export function filePathToNextRoutePath(filePath: string): string | null {
    const match = filePath.match(/(?:^|\/)(?:src\/)?app\/(.*\/)?route\.[cm]?[jt]sx?$/i);
    if (!match) return null;

    const rawSegments = (match[1] ?? "")
        .split("/")
        .filter((seg) => seg.length > 0 && !(seg.startsWith("(") && seg.endsWith(")")));

    return "/" + rawSegments.join("/");
}

/** Scan a handler node for auth/session calls or HOC wrappers like `withAuth(...)`. */
function findAuthGuardsInNode(
    node: ts.Node,
    sf: ts.SourceFile,
    filePath: string,
    customAuthGuards: string[],
    orderIndex: number,
): GuardNode[] {
    const guards: GuardNode[] = [];
    const patterns = [
        ...DEFAULT_NEXT_AUTH_PATTERNS,
        ...customAuthGuards.map((g) => g.toLowerCase()),
    ];

    function visit(curr: ts.Node): void {
        if (ts.isCallExpression(curr)) {
            const text = curr.expression.getText(sf);
            const lower = `${text.toLowerCase()}(`;
            if (patterns.some((p) => lower.includes(p))) {
                guards.push({
                    name: text,
                    kind: "session_check",
                    orderIndex,
                    location: getLocation(sf, curr, filePath),
                });
            }
        }
        ts.forEachChild(curr, visit);
    }

    visit(node);
    return guards;
}

function hasInlineUseServer(node: ts.Node): boolean {
    let body: ts.Block | undefined;
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
        if (node.body && ts.isBlock(node.body)) {
            body = node.body;
        }
    }
    const firstStmt = body?.statements[0];
    return firstStmt ? isUseServerDirective(firstStmt) : false;
}

/** Extract Next.js App Router API endpoints (`route.ts`) and `"use server"` Server Actions. */
export function extractNextJsRoutes(
    ctx: ResilientProgramContext,
    customAuthGuards: string[] = [],
): NextJsIndexResult {
    const routes: RouteNode[] = [];
    const warnings: string[] = [];
    let orderCounter = 0;

    for (const loaded of ctx.sourceFiles) {
        const sf = loaded.sourceFile;
        const appRoutePath = filePathToNextRoutePath(loaded.filePath);
        const fileHasUseServer =
            sf.statements.length > 0 && isUseServerDirective(sf.statements[0]!);

        for (const stmt of sf.statements) {
            if (!hasExportModifier(stmt)) continue;

            // Case 1: `export async function POST(...) {}`
            if (ts.isFunctionDeclaration(stmt) && stmt.name) {
                const fnName = stmt.name.text;
                const orderIndex = orderCounter++;
                const loc = getLocation(sf, stmt, loaded.filePath);

                if (appRoutePath && NEXT_HTTP_METHODS.has(fnName)) {
                    routes.push({
                        id: `${fnName}:${appRoutePath}:${loaded.filePath}:${loc.startLine}`,
                        framework: "nextjs_app_router",
                        method: fnName,
                        path: appRoutePath,
                        handlerId: `${loaded.filePath}#${fnName}@L${loc.startLine}`,
                        guards: findAuthGuardsInNode(stmt, sf, loaded.filePath, customAuthGuards, orderIndex),
                        orderIndex,
                        location: loc,
                    });
                } else if (fileHasUseServer || hasInlineUseServer(stmt)) {
                    routes.push({
                        id: `ACTION:${fnName}:${loaded.filePath}:${loc.startLine}`,
                        framework: "nextjs_server_action",
                        method: "POST",
                        path: `server-action:${fnName}`,
                        handlerId: `${loaded.filePath}#${fnName}@L${loc.startLine}`,
                        guards: findAuthGuardsInNode(stmt, sf, loaded.filePath, customAuthGuards, orderIndex),
                        orderIndex,
                        location: loc,
                    });
                }
            }

            // Case 2: `export const POST = async (...) => {}` or `export const act = withAuth(...)`
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
                    const varName = decl.name.text;
                    const orderIndex = orderCounter++;
                    const loc = getLocation(sf, decl, loaded.filePath);

                    if (appRoutePath && NEXT_HTTP_METHODS.has(varName)) {
                        routes.push({
                            id: `${varName}:${appRoutePath}:${loaded.filePath}:${loc.startLine}`,
                            framework: "nextjs_app_router",
                            method: varName,
                            path: appRoutePath,
                            handlerId: `${loaded.filePath}#${varName}@L${loc.startLine}`,
                            guards: findAuthGuardsInNode(
                                decl.initializer,
                                sf,
                                loaded.filePath,
                                customAuthGuards,
                                orderIndex,
                            ),
                            orderIndex,
                            location: loc,
                        });
                    } else if (fileHasUseServer || hasInlineUseServer(decl.initializer)) {
                        routes.push({
                            id: `ACTION:${varName}:${loaded.filePath}:${loc.startLine}`,
                            framework: "nextjs_server_action",
                            method: "POST",
                            path: `server-action:${varName}`,
                            handlerId: `${loaded.filePath}#${varName}@L${loc.startLine}`,
                            guards: findAuthGuardsInNode(
                                decl.initializer,
                                sf,
                                loaded.filePath,
                                customAuthGuards,
                                orderIndex,
                            ),
                            orderIndex,
                            location: loc,
                        });
                    }
                }
            }
        }
    }

    return { routes, warnings };
}