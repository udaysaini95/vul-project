import type { ScanSummary, Severity } from "@proofgate/types";

function mapLevel(severity: Severity): "error" | "warning" | "note" {
    if (severity === "CRITICAL" || severity === "HIGH") return "error";
    if (severity === "MEDIUM") return "warning";
    return "note";
}

/** Convert a ProofGate ScanSummary into GitHub-compatible SARIF 2.1.0 JSON. */
export function toSarifReport(summary: ScanSummary) {
    const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();

    for (const f of summary.findings) {
        if (!ruleMap.has(f.cwe)) {
            ruleMap.set(f.cwe, {
                id: f.cwe,
                name: f.cwe,
                shortDescription: { text: f.title },
            });
        }
    }

    return {
        $schema:
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: [
            {
                tool: {
                    driver: {
                        name: "ProofGate",
                        version: "0.1.0",
                        rules: [...ruleMap.values()],
                    },
                },
                results: summary.findings.map((f) => ({
                    ruleId: f.cwe,
                    level: mapLevel(f.severity),
                    message: {
                        text: `${f.title} (CVSS ${f.cvssScore}, ${f.status}). Path: ${f.attackPath.map((s) => s.label).join(" -> ")}`,
                    },
                    locations: [
                        {
                            physicalLocation: {
                                artifactLocation: { uri: f.filePath },
                                region: { startLine: f.startLine, endLine: f.endLine },
                            },
                        },
                    ],
                })),
            },
        ],
    };
}