import { redis } from "../cache/client";

export async function storeSession(sessionId, accessToken) {
  return redis.set("session:" + sessionId, accessToken, { EX: 1800 });
}
