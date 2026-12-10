import { getOrdersReport } from "../db/reportQueries.js";

export async function handleGetReports(req: { query: Record<string, string | undefined> }) {
  const userId = req.query.userId ?? "0";
  const sortBy = req.query.sortBy ?? "created_at";
  return getOrdersReport(userId, sortBy);
}
