import ts from "typescript";
import {
    toPosixRelative,
    type ResilientProgramContext,
} from "../adapters/ts-program.js";

export interface IndexedFunction {
    id: string;
    name: string;
    filePath: string;
    startLine: number;
    endLine: number;
    params: string[];
    node: ts.FunctionLikeDeclarationBase;
    sourceFile: ts.SourceFile;
}

export interface CallSiteRecord {
    callerId: string;
    calleeId: string;
    callNode: ts.CallExpression;
    filePath: string;
    line: number;
}

export interface RepoCallGraph {
    functions: Map<string, IndexedFunction>;
    callees: Map<string, Set<string>>;
    callers: Map<string, Set<string>>;
    callSites: CallSiteRecord[];
    /** Strongly Connected Components in bottom-up topological order (callees first). */
    sccsBottomUp: string[][];
}

function isFunctionLike(node: ts.Node): node is ts.FunctionLikeDeclarationBase {
    return (
        ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isArrowFunction(node) ||
        ts.isMethodDeclaration(node)
    );
}

function getFunctionName(node: ts.FunctionLikeDeclarationBase, line: number): string {
    if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name) {
        return node.name.getText();
    }
    if (
        (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
        ts.isVariableDeclaration(node.parent) &&
        ts.isIdentifier(node.parent.name)
    ) {
        return node.parent.name.text;
    }
    if (
        (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
        ts.isBinaryExpression(node.parent) &&
        node.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isPropertyAccessExpression(node.parent.left)
    ) {
        return node.parent.left.name.text;
    }

    if (
        (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
        ts.isPropertyAssignment(node.parent)
    ) {
        return node.parent.name.getText();
    }
    return `anonymous@L${line}`;
}

function getDeclKey(filePath: string, node: ts.Node, sf: ts.SourceFile): string {
    return `${filePath}@${node.getStart(sf)}`;
}

/** Resolve a callee expression across file imports to its declaration key. */
function resolveTargetDeclKeys(
    expr: ts.Expression,
    checker: ts.TypeChecker,
    repoRoot: string,
): string[] {
    try {
        let symbol = checker.getSymbolAtLocation(expr);
        if (!symbol && ts.isPropertyAccessExpression(expr)) {
            symbol = checker.getSymbolAtLocation(expr.name);
        }
        if (!symbol) return [];

        if ((symbol.flags & ts.SymbolFlags.Alias) !== 0) {
            symbol = checker.getAliasedSymbol(symbol);
        }

        const decls = symbol.declarations ?? [];
        const keys: string[] = [];

        for (const decl of decls) {
            const sf = decl.getSourceFile();
            const relPath = toPosixRelative(repoRoot, sf.fileName);

            if (isFunctionLike(decl)) {
                keys.push(getDeclKey(relPath, decl, sf));
            } else if (
                ts.isVariableDeclaration(decl) &&
                decl.initializer &&
                isFunctionLike(decl.initializer)
            ) {
                keys.push(getDeclKey(relPath, decl.initializer, sf));
            }
        }
        return keys;
    } catch {
        return [];
    }
}

/**
 * Tarjan's Strongly Connected Components algorithm — O(V + E).
 * Pops SCCs after visiting all outgoing callees, giving natural bottom-up order.
 */
export function computeTarjanSCC(
    nodeIds: string[],
    adjacency: Map<string, Set<string>>,
): string[][] {
    let index = 0;
    const indices = new Map<string, number>();
    const lowlink = new Map<string, number>();
    const onStack = new Set<string>();
    const stack: string[] = [];
    const sccs: string[][] = [];

    function strongConnect(v: string): void {
        indices.set(v, index);
        lowlink.set(v, index);
        index++;
        stack.push(v);
        onStack.add(v);

        for (const w of adjacency.get(v) ?? []) {
            if (!indices.has(w)) {
                strongConnect(w);
                lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
            } else if (onStack.has(w)) {
                lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
            }
        }

        if (lowlink.get(v) === indices.get(v)) {
            const component: string[] = [];
            while (stack.length > 0) {
                const w = stack.pop()!;
                onStack.delete(w);
                component.push(w);
                if (w === v) break;
            }
            sccs.push(component);
        }
    }

    for (const id of nodeIds) {
        if (!indices.has(id)) {
            strongConnect(id);
        }
    }

    return sccs;
}

/** Build the cross-file Call Graph and compute bottom-up SCC order. */
export function buildCallGraph(ctx: ResilientProgramContext): RepoCallGraph {
    const functions = new Map<string, IndexedFunction>();
    const declKeyToFnId = new Map<string, string>();
    const callees = new Map<string, Set<string>>();
    const callers = new Map<string, Set<string>>();
    const callSites: CallSiteRecord[] = [];

    // Pass 1: Index all functions and methods across the repo
    for (const loaded of ctx.sourceFiles) {
        const sf = loaded.sourceFile;

        function collect(node: ts.Node): void {
            if (isFunctionLike(node) && node.body) {
                const startLine = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
                const endLine = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
                const name = getFunctionName(node, startLine);
                const id = `${loaded.filePath}#${name}@L${startLine}`;

                const params = node.parameters.map((p) => p.name.getText(sf));
                functions.set(id, {
                    id,
                    name,
                    filePath: loaded.filePath,
                    startLine,
                    endLine,
                    params,
                    node,
                    sourceFile: sf,
                });

                declKeyToFnId.set(getDeclKey(loaded.filePath, node, sf), id);
                callees.set(id, new Set());
                callers.set(id, new Set());
            }
            ts.forEachChild(node, collect);
        }

        collect(sf);
    }

    // Pass 2: Link call expressions across files using TypeChecker
    for (const loaded of ctx.sourceFiles) {
        const sf = loaded.sourceFile;

        function linkCalls(node: ts.Node, currentCallerId: string | null): void {
            let activeCaller = currentCallerId;
            if (isFunctionLike(node) && node.body) {
                activeCaller = declKeyToFnId.get(getDeclKey(loaded.filePath, node, sf)) ?? activeCaller;
            }

            if (ts.isCallExpression(node) && activeCaller) {
                const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
                const targetKeys = resolveTargetDeclKeys(node.expression, ctx.checker, ctx.repoRoot);

                for (const key of targetKeys) {
                    const calleeId = declKeyToFnId.get(key);
                    if (calleeId) {
                        callees.get(activeCaller)!.add(calleeId);
                        callers.get(calleeId)!.add(activeCaller);
                        callSites.push({
                            callerId: activeCaller,
                            calleeId,
                            callNode: node,
                            filePath: loaded.filePath,
                            line,
                        });
                    }
                }
            }

            ts.forEachChild(node, (child) => linkCalls(child, activeCaller));
        }

        linkCalls(sf, null);
    }

    const sccsBottomUp = computeTarjanSCC([...functions.keys()], callees);

    return {
        functions,
        callees,
        callers,
        callSites,
        sccsBottomUp,
    };
}