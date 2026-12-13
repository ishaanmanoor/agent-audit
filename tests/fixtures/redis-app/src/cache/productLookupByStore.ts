import { redis } from "./client";

const productKinds = new Set(["book", "tool", "supply"]);

export async function cachedProduct(req) {
  const kind = productKinds.has(req.params.kind) ? req.params.kind : "book";
  const key = ["product", req.user.storeId, kind, req.params.productId].join(":");
  return redis.get(key);
}
