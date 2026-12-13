import { knex } from "./client";

export function sortInvoices(request) {
  return knex.raw(`SELECT * FROM invoices ORDER BY ${request.query.sort}`);
}
