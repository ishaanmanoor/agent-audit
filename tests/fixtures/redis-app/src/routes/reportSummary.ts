import { redis } from "../cache/client";

export async function reportSummary(_req, res) {
  const keys = await redis.keys("*");
  res.json({ count: keys.length });
}
