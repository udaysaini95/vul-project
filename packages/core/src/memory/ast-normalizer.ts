import crypto from "node:crypto";
import ts from "typescript";

/**
 * Serialize AST structure stripping comments, whitespace, and source positions,
 * then SHA-256 hash so reformatting preserves the hash while logic changes break it.
 */
export function computeStructuralAstHash(
    node: ts.Node,
    sf: ts.SourceFile,
): string {
    const tokens: string[] = [];

    function serialize(curr: ts.Node): void {
        const kindName = ts.SyntaxKind[curr.kind] ?? String(curr.kind);
        if (
            ts.isIdentifier(curr) ||
            ts.isStringLiteral(curr) ||
            ts.isNumericLiteral(curr)
        ) {
            tokens.push(`${kindName}(${curr.text})`);
        } else if (ts.isNoSubstitutionTemplateLiteral(curr)) {
            tokens.push(`Template(${curr.text})`);
        } else {
            tokens.push(kindName);
        }
        ts.forEachChild(curr, serialize);
    }

    serialize(node);
    void sf; // Keep explicit parameter parity for callers
    return crypto.createHash("sha256").update(tokens.join("|"), "utf8").digest("hex");
}