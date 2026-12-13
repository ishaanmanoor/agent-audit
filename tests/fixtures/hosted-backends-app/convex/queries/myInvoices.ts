import { query } from "../_generated/server";

export const myInvoices = query({
  handler: async (ctx) => {
    const identity = await ctx.auth.getUserIdentity();
    if (!identity) {
      throw new Error("Sign in required");
    }
    return ctx.db.query("invoices")
      .filter((q) => q.eq(q.field("ownerId"), identity.subject))
      .collect();
  }
});
