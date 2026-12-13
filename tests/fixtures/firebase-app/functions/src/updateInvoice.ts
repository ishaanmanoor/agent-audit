import { onCall } from "firebase-functions/v2/https";
import { archiveInvoice } from "./billing";

export const updateInvoice = onCall(async (request) => {
  return archiveInvoice(request.data.invoiceId);
});
