import { onRequest } from "firebase-functions/v2/https";
import { loadReceipt, verifyBearer } from "./receipts";

export const getReceiptForCaller = onRequest(async (request, response) => {
  const userId = await verifyBearer(request);
  const receipt = await loadReceipt(String(request.query.receiptId));
  if (receipt.ownerId !== userId) {
    response.sendStatus(404);
    return;
  }
  response.json(receipt);
});
