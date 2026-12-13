import { onRequest } from "firebase-functions/v2/https";
import { loadReceipt, verifyBearer } from "./receipts";

export const getReceipt = onRequest(async (request, response) => {
  const userId = await verifyBearer(request);
  const receipt = await loadReceipt(String(request.query.receiptId));
  response.json({ requestedBy: userId, receipt: receipt });
});
