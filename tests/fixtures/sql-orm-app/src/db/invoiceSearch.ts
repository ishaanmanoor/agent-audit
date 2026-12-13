import { prisma } from "./client";

export async function invoiceById(invoiceId: string) {
  return prisma.$queryRawUnsafe("SELECT * FROM invoices WHERE id = '" + invoiceId + "'");
}
