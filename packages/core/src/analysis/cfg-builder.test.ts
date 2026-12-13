import test from "node:test";
import assert from "node:assert/strict";
import ts from "typescript";
import { buildFunctionCFG, isTargetAuthenticated } from "./cfg-builder.js";

function parseSingleFn(code: string): {
  fn: ts.FunctionDeclaration;
  sf: ts.SourceFile;
} {
  const sf = ts.createSourceFile("sample.ts", code, ts.ScriptTarget.ES2022, true);
  const fn = sf.statements.find(ts.isFunctionDeclaration);
  assert.ok(fn);
  return { fn, sf };
}

test("marks code after early-return auth check as authenticated", () => {
  const code = `
    export async function handler(req: any, res: any) {
      const session = req.session;
      if (!session) {
        return res.status(401).json({ error: "unauthorized" });
      }
      db.query("SELECT * FROM orders");
    }
  `;
  const { fn, sf } = parseSingleFn(code);
  const cfg = buildFunctionCFG(fn, sf, false);
  const sinkPos = code.indexOf("db.query");

  assert.equal(isTargetAuthenticated(cfg, sinkPos, sf), true);
});

test("detects unauthenticated else branch and merge block after positive if(user)", () => {
  const code = `
    export async function handler(req: any) {
      if (req.user) {
        db.query("safe_branch");
      } else {
        db.query("unsafe_else_branch");
      }
      db.query("unsafe_merge_branch");
    }
  `;
  const { fn, sf } = parseSingleFn(code);
  const cfg = buildFunctionCFG(fn, sf, false);

  assert.equal(isTargetAuthenticated(cfg, code.indexOf('db.query("safe_branch")'), sf), true);
  assert.equal(isTargetAuthenticated(cfg, code.indexOf('db.query("unsafe_else_branch")'), sf), false);
  assert.equal(isTargetAuthenticated(cfg, code.indexOf('db.query("unsafe_merge_branch")'), sf), false);
});