import ts from "typescript";

export interface CFGEdge {
    from: number;
    to: number;
    setsAuth: boolean;
}

export interface CFGBlock {
    id: number;
    label: string;
    nodes: ts.Node[];
    terminates: boolean;
    callsDirectAuth: boolean;
    authIn: boolean;
    authOut: boolean;
}

export interface FunctionCFG {
    blocks: CFGBlock[];
    edges: CFGEdge[];
    entryBlockId: number;
}

const AUTH_IDENT_HINTS = [
    "user",
    "session",
    "auth",
    "token",
    "jwt",
    "admin",
    "role",
    "currentuser",
];

const DIRECT_AUTH_CALL_HINTS = [
    "requireauth",
    "verifyjwt",
    "verifytoken",
    "authenticate",
    "ensureauth",
    "assertauth",
    "protect",
];

function isNegativeAuthCondition(expr: ts.Expression, sf: ts.SourceFile): boolean {
    const text = expr.getText(sf).toLowerCase();
    const mentionsAuth = AUTH_IDENT_HINTS.some((h) => text.includes(h));
    if (!mentionsAuth) return false;

    if (ts.isPrefixUnaryExpression(expr) && expr.operator === ts.SyntaxKind.ExclamationToken) {
        return true; // `!session`, `!req.user`, `!token`
    }
    if (
        ts.isBinaryExpression(expr) &&
        (expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
            expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)
    ) {
        const rhs = expr.right.getText(sf).toLowerCase();
        const lhs = expr.left.getText(sf).toLowerCase();
        return rhs === "null" || rhs === "undefined" || lhs === "null" || rhs === "false";
    }
    return false;
}

function isPositiveAuthCondition(expr: ts.Expression, sf: ts.SourceFile): boolean {
    if (isNegativeAuthCondition(expr, sf)) return false;
    const text = expr.getText(sf).toLowerCase();
    return AUTH_IDENT_HINTS.some((h) => text.includes(h));
}

function containsDirectAuthCall(node: ts.Node, sf: ts.SourceFile): boolean {
    let found = false;
    function visit(curr: ts.Node): void {
        if (found) return;
        if (ts.isCallExpression(curr)) {
            const callee = curr.expression.getText(sf).toLowerCase();
            if (DIRECT_AUTH_CALL_HINTS.some((h) => callee.includes(h))) {
                found = true;
                return;
            }
        }
        ts.forEachChild(curr, visit);
    }
    visit(node);
    return found;
}

function isTerminatingStmt(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true;
    if (ts.isBlock(stmt)) {
        return stmt.statements.some((s) => isTerminatingStmt(s));
    }
    return false;
}

/** Build a Basic-Block Control-Flow Graph and compute must-auth dominance. */
export function buildFunctionCFG(
    fnNode: ts.FunctionLikeDeclarationBase,
    sf: ts.SourceFile,
    initialAuth = false,
): FunctionCFG {
    const blocks: CFGBlock[] = [];
    const edges: CFGEdge[] = [];

    function createBlock(label: string): CFGBlock {
        const b: CFGBlock = {
            id: blocks.length,
            label,
            nodes: [],
            terminates: false,
            callsDirectAuth: false,
            authIn: false,
            authOut: false,
        };
        blocks.push(b);
        return b;
    }

    function addEdge(from: number, to: number, setsAuth = false): void {
        edges.push({ from, to, setsAuth });
    }

    const entry = createBlock("entry");

    if (!fnNode.body) {
        solveAuthFixpoint(blocks, edges, entry.id, initialAuth);
        return { blocks, edges, entryBlockId: entry.id };
    }

    if (!ts.isBlock(fnNode.body)) {
        // Arrow expression body: `() => db.query(...)`
        entry.nodes.push(fnNode.body);
        entry.callsDirectAuth = containsDirectAuthCall(fnNode.body, sf);
        solveAuthFixpoint(blocks, edges, entry.id, initialAuth);
        return { blocks, edges, entryBlockId: entry.id };
    }

    /** Recursively append statements starting at `currBlock`; returns outgoing open block (or null if terminated). */
    function appendStatements(
        stmts: readonly ts.Statement[],
        startBlock: CFGBlock,
    ): CFGBlock | null {
        let curr: CFGBlock | null = startBlock;

        for (const stmt of stmts) {
            if (!curr) break; // Unreachable after return/throw

            if (ts.isIfStatement(stmt)) {
                curr.nodes.push(stmt.expression);
                const negAuth = isNegativeAuthCondition(stmt.expression, sf);
                const posAuth = isPositiveAuthCondition(stmt.expression, sf);

                const thenStart = createBlock("if_then");
                addEdge(curr.id, thenStart.id, posAuth);
                const thenEnd = ts.isBlock(stmt.thenStatement)
                    ? appendStatements(stmt.thenStatement.statements, thenStart)
                    : appendStatements([stmt.thenStatement], thenStart);

                const elseStart = createBlock("if_else");
                addEdge(curr.id, elseStart.id, negAuth);
                let elseEnd: CFGBlock | null = elseStart;
                if (stmt.elseStatement) {
                    elseEnd = ts.isBlock(stmt.elseStatement)
                        ? appendStatements(stmt.elseStatement.statements, elseStart)
                        : appendStatements([stmt.elseStatement], elseStart);
                }

                if (!thenEnd && !elseEnd) {
                    curr = null;
                    continue;
                }

                const merge = createBlock("if_merge");
                if (thenEnd) addEdge(thenEnd.id, merge.id, false);
                if (elseEnd) addEdge(elseEnd.id, merge.id, false);
                curr = merge;
                continue;
            }

            if (ts.isTryStatement(stmt)) {
                const tryStart = createBlock("try_body");
                addEdge(curr.id, tryStart.id, false);
                const tryEnd = appendStatements(stmt.tryBlock.statements, tryStart);

                let catchEnd: CFGBlock | null = null;
                if (stmt.catchClause) {
                    const catchStart = createBlock("catch_body");
                    addEdge(curr.id, catchStart.id, false);
                    catchEnd = appendStatements(stmt.catchClause.block.statements, catchStart);
                }

                if (!tryEnd && !catchEnd) {
                    curr = null;
                    continue;
                }

                const afterTry = createBlock("after_try");
                if (tryEnd) addEdge(tryEnd.id, afterTry.id, false);
                if (catchEnd) addEdge(catchEnd.id, afterTry.id, false);

                curr = stmt.finallyBlock
                    ? appendStatements(stmt.finallyBlock.statements, afterTry)
                    : afterTry;
                continue;
            }

            if (ts.isBlock(stmt)) {
                curr = appendStatements(stmt.statements, curr);
                continue;
            }

            curr.nodes.push(stmt);
            if (containsDirectAuthCall(stmt, sf)) {
                curr.callsDirectAuth = true;
            }
            if (isTerminatingStmt(stmt)) {
                curr.terminates = true;
                curr = null;
            }
        }

        return curr;
    }

    appendStatements(fnNode.body.statements, entry);
    solveAuthFixpoint(blocks, edges, entry.id, initialAuth);
    return { blocks, edges, entryBlockId: entry.id };
}

/**
 * Forward must-analysis fixpoint: a block is authenticated ONLY if ALL incoming
 * paths are authenticated (or the incoming edge itself checks auth).
 */
function solveAuthFixpoint(
    blocks: CFGBlock[],
    edges: CFGEdge[],
    entryId: number,
    initialAuth: boolean,
): void {
    const incoming = new Map<number, CFGEdge[]>();
    for (const e of edges) {
        const list = incoming.get(e.to) ?? [];
        list.push(e);
        incoming.set(e.to, list);
    }

    for (const b of blocks) {
        b.authIn = b.id === entryId ? initialAuth : true;
        b.authOut = b.authIn || b.callsDirectAuth;
    }

    const MAX_ITER = 50;
    for (let iter = 0; iter < MAX_ITER; iter++) {
        let changed = false;

        for (const b of blocks) {
            const nextIn =
                b.id === entryId
                    ? initialAuth
                    : (incoming.get(b.id) ?? []).length > 0 &&
                    (incoming.get(b.id) ?? []).every(
                        (edge) => blocks[edge.from]!.authOut || edge.setsAuth,
                    );

            const nextOut = nextIn || b.callsDirectAuth;
            if (nextIn !== b.authIn || nextOut !== b.authOut) {
                b.authIn = nextIn;
                b.authOut = nextOut;
                changed = true;
            }
        }

        if (!changed) break;
    }
}

/** Check whether a target AST node (e.g., a SQL sink) is guaranteed authenticated in the CFG. */
export function isTargetAuthenticated(
    cfg: FunctionCFG,
    targetPos: number,
    sf: ts.SourceFile,
): boolean {
    for (const block of cfg.blocks) {
        let localAuth = block.authIn;
        for (const node of block.nodes) {
            if (targetPos >= node.getStart(sf) && targetPos <= node.getEnd()) {
                return localAuth;
            }
            if (containsDirectAuthCall(node, sf)) {
                localAuth = true;
            }
        }
    }
    return false;
}