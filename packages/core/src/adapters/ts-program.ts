import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";

const IGNORED_DIRS = new Set([
    "node_modules",
    ".git",
    ".next",
    "dist",
    "build",
    "out",
    "coverage",
    ".proofgate",
]);

const SUPPORTED_EXTENSIONS = new Set([
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
]);

export interface LoadedSourceFile {
    /** POSIX path relative to repoRoot, e.g. "src/routes/reports.ts" */
    filePath: string;
    absPath: string;
    sourceFile: ts.SourceFile;
    contentHash: string;
    syntaxErrors: string[];
}

export interface ResilientProgramContext {
    repoRoot: string;
    program: ts.Program;
    checker: ts.TypeChecker;
    sourceFiles: LoadedSourceFile[];
    usedFallbackConfig: boolean;
    warnings: string[];
}

/** Normalize any OS path to forward-slash POSIX relative to repoRoot. */
export function toPosixRelative(repoRoot: string, targetPath: string): string {
    const abs = path.isAbsolute(targetPath)
        ? path.resolve(targetPath)
        : path.resolve(repoRoot, targetPath);
    return path.relative(repoRoot, abs).split(path.sep).join("/");
}

/** Normalize line endings before hashing so Windows CRLF and Linux LF match. */
export function sha256Normalized(content: string): string {
    const normalized = content.replace(/\r\n/g, "\n");
    return crypto.createHash("sha256").update(normalized, "utf8").digest("hex");
}

function readGitignorePrefixes(repoRoot: string): string[] {
    const gitignorePath = path.join(repoRoot, ".gitignore");
    if (!fs.existsSync(gitignorePath)) return [];
    try {
        return fs
            .readFileSync(gitignorePath, "utf8")
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter((line) => line.length > 0 && !line.startsWith("#") && !line.startsWith("!"))
            .map((line) => line.replace(/^\/+/, "").replace(/\/+$/, ""));
    } catch {
        return [];
    }
}

function isIgnoredByGitignore(relPosix: string, prefixes: string[]): boolean {
    return prefixes.some(
        (prefix) => relPosix === prefix || relPosix.startsWith(`${prefix}/`),
    );
}

/** Walk repository safely, skipping dependencies, binaries, and oversized bundles. */
export function discoverSourceFiles(
    repoRoot: string,
    maxFileBytes = 512_000,
): { files: string[]; skipped: string[] } {
    const files: string[] = [];
    const skipped: string[] = [];
    const gitignorePrefixes = readGitignorePrefixes(repoRoot);

    function walk(currentDir: string): void {
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(currentDir, { withFileTypes: true });
        } catch {
            skipped.push(toPosixRelative(repoRoot, currentDir));
            return;
        }

        for (const entry of entries) {
            const fullPath = path.join(currentDir, entry.name);
            const relPosix = toPosixRelative(repoRoot, fullPath);

            if (entry.isDirectory()) {
                if (IGNORED_DIRS.has(entry.name) || isIgnoredByGitignore(relPosix, gitignorePrefixes)) {
                    continue;
                }
                walk(fullPath);
                continue;
            }

            if (!entry.isFile()) continue;
            if (entry.name.endsWith(".d.ts") || entry.name.endsWith(".min.js")) continue;

            const ext = path.extname(entry.name).toLowerCase();
            if (!SUPPORTED_EXTENSIONS.has(ext)) continue;
            if (isIgnoredByGitignore(relPosix, gitignorePrefixes)) continue;

            try {
                const stat = fs.statSync(fullPath);
                if (stat.size > maxFileBytes) {
                    skipped.push(`${relPosix} (exceeds ${maxFileBytes} bytes)`);
                    continue;
                }
                files.push(fullPath);
            } catch {
                skipped.push(relPosix);
            }
        }
    }

    walk(repoRoot);
    files.sort();
    return { files, skipped };
}

function defaultCompilerOptions(): ts.CompilerOptions {
    return {
        allowJs: true,
        checkJs: false,
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext,
        esModuleInterop: true,
        resolveJsonModule: true,
        noEmit: true,
        skipLibCheck: true,
    };
}

/** Load repo tsconfig.json or fall back to safe in-memory JS/TS options. */
export function loadCompilerOptions(repoRoot: string): {
    options: ts.CompilerOptions;
    usedFallback: boolean;
    warnings: string[];
} {
    const warnings: string[] = [];
    const configPath = ts.findConfigFile(repoRoot, ts.sys.fileExists, "tsconfig.json");

    if (!configPath) {
        return { options: defaultCompilerOptions(), usedFallback: true, warnings };
    }

    const readResult = ts.readConfigFile(configPath, ts.sys.readFile);
    if (readResult.error) {
        warnings.push(
            `Failed to read tsconfig.json (${ts.flattenDiagnosticMessageText(readResult.error.messageText, " ")}); using fallback compiler options.`,
        );
        return { options: defaultCompilerOptions(), usedFallback: true, warnings };
    }

    const parsed = ts.parseJsonConfigFileContent(
        readResult.config,
        ts.sys,
        path.dirname(configPath),
    );

    if (parsed.errors.length > 0) {
        warnings.push(
            `tsconfig.json had ${parsed.errors.length} diagnostic(s); merging safe defaults.`,
        );
    }

    return {
        options: {
            ...parsed.options,
            allowJs: true,
            noEmit: true,
            skipLibCheck: true,
        },
        usedFallback: false,
        warnings,
    };
}

/** Build a resilient TypeScript Program + TypeChecker for any JS/TS repo. */
export function createResilientProgram(rawRepoRoot: string): ResilientProgramContext {
    const repoRoot = path.resolve(rawRepoRoot);
    const { files, skipped } = discoverSourceFiles(repoRoot);
    const { options, usedFallback, warnings } = loadCompilerOptions(repoRoot);

    for (const skippedItem of skipped) {
        warnings.push(`Skipped: ${skippedItem}`);
    }

    const program = ts.createProgram(files, options);
    const checker = program.getTypeChecker();

    const fileSet = new Set(files.map((f) => path.resolve(f).toLowerCase()));
    const sourceFiles: LoadedSourceFile[] = [];

    for (const sf of program.getSourceFiles()) {
        const resolvedSfPath = path.resolve(sf.fileName);
        if (!fileSet.has(resolvedSfPath.toLowerCase())) {
            continue; // Ignore external lib.*.d.ts and node_modules/@types files
        }

        const syntaxDiags = program.getSyntacticDiagnostics(sf);
        const syntaxErrors = syntaxDiags.map((diag) => {
            const line = sf.getLineAndCharacterOfPosition(diag.start).line + 1;
            const msg = ts.flattenDiagnosticMessageText(diag.messageText, " ");
            return `Line ${line}: ${msg}`;
        });

        if (syntaxErrors.length > 0) {
            warnings.push(
                `Partial AST mode for ${toPosixRelative(repoRoot, resolvedSfPath)}: ${syntaxErrors[0]}`,
            );
        }

        sourceFiles.push({
            filePath: toPosixRelative(repoRoot, resolvedSfPath),
            absPath: resolvedSfPath,
            sourceFile: sf,
            contentHash: sha256Normalized(sf.getFullText()),
            syntaxErrors,
        });
    }

    return {
        repoRoot,
        program,
        checker,
        sourceFiles,
        usedFallbackConfig: usedFallback,
        warnings,
    };
}