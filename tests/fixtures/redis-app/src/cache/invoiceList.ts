import { redis } from "./client";

export async function cachedInvoices(req) {
  const key = "invoice-list:" + req.params.accountId;
  return redis.get(key);
}
