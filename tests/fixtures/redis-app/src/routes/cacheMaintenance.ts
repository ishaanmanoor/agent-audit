import { redis } from "../cache/client";

export async function refreshCache(_req, res) {
  await redis.flushAll();
  res.sendStatus(204);
}
