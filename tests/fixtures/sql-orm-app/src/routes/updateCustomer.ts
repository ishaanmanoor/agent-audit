import { prisma } from "../db/client";

export async function updateCustomer(req) {
  return prisma.customer.update({ where: { id: req.params.id }, data: req.body });
}
