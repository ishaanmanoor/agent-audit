import { mutation } from "../_generated/server";
import { v } from "convex/values";

export const updateMyInvoice = mutation({
  args: { invoiceId: v.id("invoices"), totalCents: v.number() },
  handler: async (ctx, args) => {
    const identity = await ctx.auth.getUserIdentity();
    if (!identity) {
      throw new Error("Sign in required");
    }
    const invoice = await ctx.db.get(args.invoiceId);
    if (invoice.ownerId !== identity.subject) {
      throw new Error("Invoice access denied");
    }
    await ctx.db.patch(args.invoiceId, { totalCents: args.totalCents });
  }
});
