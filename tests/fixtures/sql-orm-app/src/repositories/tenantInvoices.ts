import { prisma } from "../db/client";

export async function invoicesForTenant(tenantId: string) {
  return prisma.invoice.findMany({ where: { tenantId: tenantId, state: "open" } });
}
