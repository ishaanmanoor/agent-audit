import { prisma } from "../db/client";

export async function invoiceHistoryForTenant(request) {
  const tenantId = request.user.tenantId;
  return prisma.invoice.findMany({ where: { state: "open" } });
}
