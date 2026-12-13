import { mutation } from "../_generated/server";
import { v } from "convex/values";

export const updateInvoice = mutation({
  args: { invoiceId: v.id("invoices"), totalCents: v.number() },
  handler: async (ctx, args) => {
    await ctx.db.patch(args.invoiceId, { totalCents: args.totalCents });
  }
});
