import { redis } from "../cache/client";

export async function rebuildInvoice(invoiceId, res) {
  await redis.del("invoice:" + invoiceId);
  res.sendStatus(204);
}
