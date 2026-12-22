import { createAdminClient } from "@/lib/supabase/admin";

export async function checkRateLimit(
  bucketKey: string,
  windowSeconds: number,
  limit: number
): Promise<boolean> {
  const admin = createAdminClient();
  const { data, error } = await admin.rpc("consume_rate_limit", {
    p_key: bucketKey,
    p_window_seconds: windowSeconds,
    p_limit: limit,
  });
  if (error) return false;
  return Boolean(data);
}
