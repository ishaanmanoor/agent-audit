import { redis } from "./client";

export async function cachedProduct(req) {
  return redis.get(req.query.key);
}
