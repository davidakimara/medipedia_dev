import { createAdminClient } from "@/lib/supabase/admin";
import { constantTimeEqualHex, generateSixDigitOtp, hmacOtp } from "./crypto";

export type OtpPurpose =
  | "signup_verify"
  | "password_reset"
  | "admin_2fa"
  | "email_change"
  | "admin_pw_change";

export async function issueOtp(userId: string, purpose: OtpPurpose): Promise<{ code: string; expiresAt: Date }> {
  const admin = createAdminClient();
  const now = new Date();

  const { data: latest } = await admin
    .from("otp_codes")
    .select("created_at")
    .eq("user_id", userId)
    .eq("purpose", purpose)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (latest && now.getTime() - new Date(latest.created_at).getTime() < 60_000) {
    throw new Error("OTP_COOLDOWN");
  }

  await admin
    .from("otp_codes")
    .update({ consumed_at: now.toISOString() })
    .eq("user_id", userId)
    .eq("purpose", purpose)
    .is("consumed_at", null);

  const code = generateSixDigitOtp();
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000);

  await admin.from("otp_codes").insert({
    user_id: userId,
    purpose,
    code_hmac: hmacOtp(userId, purpose, code),
    attempts: 0,
    max_attempts: 5,
    expires_at: expiresAt.toISOString(),
  });

  return { code, expiresAt };
}

export async function verifyOtp(
  userId: string,
  purpose: OtpPurpose,
  code: string
): Promise<"valid" | "invalid" | "expired" | "locked"> {
  const admin = createAdminClient();
  const now = new Date();

  const { data: row } = await admin
    .from("otp_codes")
    .select("id, code_hmac, attempts, max_attempts, expires_at, consumed_at")
    .eq("user_id", userId)
    .eq("purpose", purpose)
    .is("consumed_at", null)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (!row) return "invalid";
  if (new Date(row.expires_at) <= now) return "expired";
  if (row.attempts >= row.max_attempts) return "locked";

  const expected = hmacOtp(userId, purpose, code);
  if (!constantTimeEqualHex(row.code_hmac, expected)) {
    const nextAttempts = row.attempts + 1;
    await admin
      .from("otp_codes")
      .update({
        attempts: nextAttempts,
        consumed_at: nextAttempts >= row.max_attempts ? now.toISOString() : null,
      })
      .eq("id", row.id);
    return nextAttempts >= row.max_attempts ? "locked" : "invalid";
  }

  await admin.from("otp_codes").update({ consumed_at: now.toISOString() }).eq("id", row.id);
  return "valid";
}
