import { prisma } from "../db/client";

export async function updateCustomerContact(req) {
  return prisma.customer.update({
    where: { id: req.params.id },
    data: { displayName: req.body.displayName, phone: req.body.phone }
  });
}
