import ts from "typescript";
import { joinTaint, type SinkNode, type TaintState } from "@proofgate/types";

export interface TaintValue {
    state: TaintState;
    /** Function parameter indices (0, 1, ...) that flow into this value. */
    paramIndices: Set<number>;
    sourceLabel?: string;
}

export type TaintEnv = Map<string, TaintValue>;

export const UNTAINTED_VALUE: TaintValue = {
    state: "UNTAINTED",
    paramIndices: new Set(),
};

export function cloneValue(v: TaintValue): TaintValue {
    return {
        state: v.state,
        paramIndices: new Set(v.paramIndices),
        sourceLabel: v.sourceLabel,
    };
}

export function joinTaintValue(a: TaintValue, b: TaintValue): TaintValue {
    const state = joinTaint(a.state, b.state);
    const paramIndices = new Set<number>([...a.paramIndices, ...b.paramIndices]);
    const sourceLabel = a.sourceLabel ?? b.sourceLabel;
    return { state, paramIndices, sourceLabel };
}

const HTTP_SOURCE_PREFIXES = [
    "req.body",
    "req.query",
    "req.params",
    "req.headers",
    "req.cookies",
    "request.json",
    "request.nexturl.searchparams",
    "searchparams.get",
    "ctx.request.body",
    "ctx.query",
];

const SANITIZER_HINTS = [
    "number(",
    "parseint(",
    "parsefloat(",
    "boolean(",
    ".parse(",
    ".safeparse(",
    "validator.",
    "escape",
    "encodeuricomponent(",
    "sanitize",
];

export interface SinkRuleMatch {
    cwe: string;
    category: SinkNode["category"];
    callee: string;
    /** Argument indices that must NOT be tainted (e.g. [0] for SQL query string). */
    vulnerableArgIndices: number[];
}

export function matchSinkRule(
    call: ts.CallExpression,
    sf: ts.SourceFile,
): SinkRuleMatch | null {
    const callee = call.expression.getText(sf);
    const lower = callee.toLowerCase();

    // Tagged template `prisma.$queryRaw\`...\`` is parameterized by Prisma — safe!
    if (lower.includes("$queryrawunsafe") || lower.includes("$executerawunsafe")) {
        return { cwe: "CWE-89", category: "sqli", callee, vulnerableArgIndices: [0] };
    }
    if (
        lower.endsWith(".query") ||
        lower.endsWith(".raw") ||
        lower === "rawquery" ||
        lower.endsWith(".rawquery")
    ) {
        return { cwe: "CWE-89", category: "sqli", callee, vulnerableArgIndices: [0] };
    }
    if (
        lower.endsWith(".find") ||
        lower.endsWith(".findone") ||
        lower.endsWith(".updateone") ||
        lower.endsWith(".deleteone")
    ) {
        const arg0 = call.arguments[0] ? unwrapExpression(call.arguments[0]) : undefined;
        // Ignore Array.prototype.find(fn) callbacks
        if (arg0 && (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0))) {
            return null;
        }
        // Ignore Sequelize `{ where: { ... } }` parameterized queries
        if (
            arg0 &&
            ts.isObjectLiteralExpression(arg0) &&
            arg0.properties.some(
                (p) => ts.isPropertyAssignment(p) && p.name.getText(sf).toLowerCase() === "where",
            )
        ) {
            return null;
        }
        return { cwe: "CWE-943", category: "nosqli", callee, vulnerableArgIndices: [0] };
    }
    if (
        lower === "fetch" ||
        lower.startsWith("axios.") ||
        lower.startsWith("got.") ||
        lower === "got" ||
        lower.startsWith("needle.")
    ) {
        return { cwe: "CWE-918", category: "ssrf", callee, vulnerableArgIndices: [0] };
    }
    if (
        lower === "exec" ||
        lower === "execsync" ||
        lower.endsWith("child_process.exec") ||
        lower.endsWith(".execsync") ||
        lower === "eval" ||
        lower.endsWith(".eval")
    ) {
        const arg0 = call.arguments[0] ? unwrapExpression(call.arguments[0]) : undefined;
        // Ignore Promise/Mongoose `.exec(cb)` callbacks
        if (arg0 && (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0))) {
            return null;
        }
        return { cwe: "CWE-78", category: "cmd_exec", callee, vulnerableArgIndices: [0] };
    }
    if (
        lower.endsWith("readfile") ||
        lower.endsWith("readfilesync") ||
        lower.endsWith("writefile") ||
        lower.endsWith("createwritestream") ||
        lower.endsWith(".sendfile") ||
        lower.endsWith(".download")
    ) {
        return {
            cwe: "CWE-22",
            category: "path_traversal",
            callee,
            vulnerableArgIndices: [0],
        };
    }
    if (lower.endsWith(".redirect")) {
        return {
            cwe: "CWE-601",
            category: "open_redirect",
            callee,
            vulnerableArgIndices: [0],
        };
    }

    return null;
}

export function unwrapExpression(expr: ts.Expression): ts.Expression {
    let curr = expr;
    while (
        ts.isParenthesizedExpression(curr) ||
        ts.isAwaitExpression(curr) ||
        ts.isAsExpression(curr) ||
        ts.isNonNullExpression(curr)
    ) {
        curr = curr.expression;
    }
    return curr;
}

/** Evaluate the 4-state taint of any expression inside a function body. */
export function evaluateExprTaint(
    rawExpr: ts.Expression,
    env: TaintEnv,
    sf: ts.SourceFile,
    allowListVars: Set<string>,
): TaintValue {
    const expr = unwrapExpression(rawExpr);
    const fullText = expr.getText(sf);
    const lowerText = fullText.toLowerCase();

    // 1. Direct HTTP source check (e.g., `req.query.sortBy`, `req.body`)
    if (HTTP_SOURCE_PREFIXES.some((src) => lowerText.startsWith(src))) {
        return {
            state: "TAINTED",
            paramIndices: new Set(),
            sourceLabel: fullText,
        };
    }

    // 2. Sanitizers clear taint to SANITIZED
    if (
        ts.isCallExpression(expr) &&
        SANITIZER_HINTS.some((s) => expr.expression.getText(sf).toLowerCase().includes(s))
    ) {
        return { state: "SANITIZED", paramIndices: new Set() };
    }

    // Allow-list lookup: `ALLOWED_COLS[sortCol]`
    if (ts.isElementAccessExpression(expr)) {
        const objName = expr.expression.getText(sf);
        if (allowListVars.has(objName) || objName.toUpperCase().includes("ALLOWED")) {
            return { state: "SANITIZED", paramIndices: new Set() };
        }
        // Dynamic dispatch/indexing into an unknown map with tainted key -> UNKNOWN
        const argTaint = evaluateExprTaint(expr.argumentExpression, env, sf, allowListVars);
        if (argTaint.state === "TAINTED" || argTaint.paramIndices.size > 0) {
            return {
                state: "UNKNOWN",
                paramIndices: new Set(argTaint.paramIndices),
                sourceLabel: argTaint.sourceLabel,
            };
        }
    }

    // 3. Variable / property path lookup
    if (ts.isIdentifier(expr) || ts.isPropertyAccessExpression(expr)) {
        if (env.has(fullText)) return cloneValue(env.get(fullText)!);
        // Check parent object taint (e.g. `req.body.user.name` -> check `req.body`)
        if (ts.isPropertyAccessExpression(expr)) {
            return evaluateExprTaint(expr.expression, env, sf, allowListVars);
        }
        return { state: "UNTAINTED", paramIndices: new Set() };
    }

    // 4. Template literal: ``SELECT ... ${sortCol}``
    if (ts.isTemplateExpression(expr)) {
        let acc: TaintValue = { state: "UNTAINTED", paramIndices: new Set() };
        for (const span of expr.templateSpans) {
            acc = joinTaintValue(acc, evaluateExprTaint(span.expression, env, sf, allowListVars));
        }
        return acc;
    }

    // 5. Binary expression: `"SELECT " + id` or `sortCol ?? "created_at"`
    if (ts.isBinaryExpression(expr)) {
        const left = evaluateExprTaint(expr.left, env, sf, allowListVars);
        const right = evaluateExprTaint(expr.right, env, sf, allowListVars);
        return joinTaintValue(left, right);
    }

    // 6. Object literal or array literal: `{ email: req.body.email }` or `{ ...req.query }`
    if (ts.isObjectLiteralExpression(expr)) {
        let acc: TaintValue = { state: "UNTAINTED", paramIndices: new Set() };
        for (const prop of expr.properties) {
            if (ts.isPropertyAssignment(prop)) {
                acc = joinTaintValue(acc, evaluateExprTaint(prop.initializer, env, sf, allowListVars));
            } else if (ts.isSpreadAssignment(prop)) {
                acc = joinTaintValue(acc, evaluateExprTaint(prop.expression, env, sf, allowListVars));
            } else if (ts.isShorthandPropertyAssignment(prop) && env.has(prop.name.text)) {
                acc = joinTaintValue(acc, env.get(prop.name.text)!);
            }
        }
        return acc;
    }

    if (ts.isCallExpression(expr)) {
        // Unknown helper call like `String(req.query.id)` preserves argument taint
        if (expr.expression.getText(sf) === "String" && expr.arguments[0]) {
            return evaluateExprTaint(expr.arguments[0], env, sf, allowListVars);
        }
        // Dynamic call `handlers[key](arg)` -> UNKNOWN
        if (ts.isElementAccessExpression(expr.expression)) {
            return { state: "UNKNOWN", paramIndices: new Set(), sourceLabel: fullText };
        }
    }

    return { state: "UNTAINTED", paramIndices: new Set() };
}