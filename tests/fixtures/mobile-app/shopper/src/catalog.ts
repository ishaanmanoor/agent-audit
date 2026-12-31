import { createClient } from "@supabase/supabase-js";

const db = createClient("https://errands.example.com", process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY!);

export async function listShops() {
  const { data } = await db.from("shops").select("id, name");
  return data;
}
