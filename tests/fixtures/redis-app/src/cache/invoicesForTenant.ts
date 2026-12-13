import { redis } from "./client";

export async function cachedInvoices(req) {
  const key = ["invoice-list", req.user.tenantId, req.params.accountId].join(":");
  return redis.get(key);
}
