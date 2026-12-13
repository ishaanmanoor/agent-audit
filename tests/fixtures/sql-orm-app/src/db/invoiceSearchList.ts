import { prisma } from "./client";

export async function invoicesForCustomer(customerId: string) {
  return prisma.$queryRaw`SELECT * FROM invoices WHERE customer_id = ${customerId}`;
}
