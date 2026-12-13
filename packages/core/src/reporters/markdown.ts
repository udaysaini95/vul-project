import type { ScanSummary } from "@proofgate/types";

export const PR_COMMENT_MARKER = "<!-- proofgate-report -->";

/** Render an idempotent Markdown report for GitHub PR comments. */
export function toPrCommentMarkdown(summary: ScanSummary): string {
    const icon =
        summary.gateAction === "BLOCK"
            ? "❌"
            : summary.gateAction === "WARN"
                ? "⚠️"
                : "✅";

    const lines: string[] = [
        PR_COMMENT_MARKER,
        `## ${icon} ProofGate Security Gate: \`${summary.gateAction}\``,
        "",
        `- **Mode:** \`${summary.mode}\` | **Files Indexed:** ${summary.filesIndexed} | **Context Read:** ${summary.contextFilesRead} | **Time:** ${summary.durationMs}ms`,
        `- **Findings:** ${summary.findings.length}`,
        "",
    ];

    if (summary.findings.length === 0) {
        lines.push("No newly introduced or active security findings detected.");
        return lines.join("\n");
    }

    for (const f of summary.findings) {
        const pathStr = f.attackPath.map((s) => `\`${s.label}\``).join(" → ");
        lines.push(
            `### [${f.severity} · CVSS ${f.cvssScore}] ${f.cwe}: ${f.title}`,
            `- **Status:** \`${f.status}\` | **Gate:** \`${f.gateAction}\` | **Location:** \`${f.filePath}:${f.startLine}\``,
            `- **Attack Path:** ${pathStr}`,
            `- **Remediation:** ${f.remediationHint}`,
            "",
        );
    }

    return lines.join("\n");
}