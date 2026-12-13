import { Invoice } from "../db/models";

export async function tenantInvoice(req) {
  return Invoice.findOne({ _id: req.params.id, tenantId: req.user.tenantId });
}
