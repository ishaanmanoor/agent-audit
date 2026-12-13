import { knex } from "./client";

const columns = { created: "created_at", total: "amount_cents" };

export function sortInvoices(requestedSort: string) {
  const column = columns[requestedSort] ?? "created_at";
  return knex.raw("SELECT * FROM invoices ORDER BY ??", [column]);
}
