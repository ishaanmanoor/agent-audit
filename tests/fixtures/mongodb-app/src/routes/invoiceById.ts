import { Invoice } from "../db/models";

export async function invoiceById(req) {
  return Invoice.findById(req.params.id);
}
