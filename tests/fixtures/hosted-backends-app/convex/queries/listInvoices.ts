import { query } from "../_generated/server";

export const listInvoices = query({
  handler: async (ctx) => {
    return ctx.db.query("invoices").collect();
  }
});
