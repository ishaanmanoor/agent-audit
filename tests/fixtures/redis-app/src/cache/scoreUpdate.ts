import { redis } from "./client";

const script = "return redis.call('INCRBY', KEYS[1], ARGV[1])";

export async function addScore(key, amount) {
  return redis.eval(script, 1, key, amount);
}
