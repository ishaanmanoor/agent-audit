import { redis } from "./client";

export async function scoreForPlayer(req) {
  return redis.eval("return redis.call('GET', '" + req.query.key + "')");
}
