import { createClient } from "@supabase/supabase-js";

const db = createClient("https://errands.example.com", process.env.EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);

export async function readBalance(userId: string) {
  const { data } = await db.from("balances").select("amount").eq("user_id", userId).single();
  return data?.amount ?? 0;
}
