// Simulated raw SQL sink for Phase 1 static taint & verifier testing.
export async function rawQuery(sql: string, params: unknown[] = []) {
  return { sql, params };
}

export async function getOrdersReport(userId: string, sortCol: string) {
  // Parameterized $1 is safe; interpolated ${sortCol} is intentionally vulnerable (CWE-89).
  return rawQuery(`SELECT * FROM orders WHERE user_id = $1 ORDER BY ${sortCol}`, [userId]);
}
