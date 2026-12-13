import { redis } from "../cache/client";

export async function reportCounts(_req, res) {
  const keys = [];
  for await (const key of redis.scanIterator({ MATCH: "report:*", COUNT: 50 })) {
    keys.push(key);
  }
  res.json({ count: keys.length });
}
