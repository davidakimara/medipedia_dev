import { NextRequest, NextResponse } from "next/server";
import { createAdminClient } from "@/lib/supabase/admin";
import { isPasswordBreached, registerSchema } from "@/lib/auth/validation";
import { checkRateLimit } from "@/lib/auth/rate-limit";
import { issueOtp } from "@/lib/auth/otp";
import { hashIp } from "@/lib/auth/crypto";

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null;
  const allowed = await checkRateLimit(`reg:ip:${hashIp(ip) ?? "unknown"}`, 3600, 30);
  if (!allowed) {
    return NextResponse.json({ error: "Too many requests. Try again later." }, { status: 429 });
  }

  const body = await req.json().catch(() => null);
  const parsed = registerSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid registration details." }, { status: 400 });
  }

  if (await isPasswordBreached(parsed.data.password)) {
    return NextResponse.json(
      { error: "This password appeared in a known data breach. Choose another." },
      { status: 400 }
    );
  }

  const admin = createAdminClient();
  const { data: existing } = await admin
    .from("profiles")
    .select("user_id")
    .eq("email_lower", parsed.data.email)
    .maybeSingle();

  if (existing) {
    return NextResponse.json({
      message: "If this email can be registered, a verification code has been sent.",
    });
  }

  const fallbackUsername = `student_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const username = parsed.data.username ?? fallbackUsername;

  const { data: created, error: authErr } = await admin.auth.admin.createUser({
    email: parsed.data.email,
    password: parsed.data.password,
    email_confirm: false,
  });

  if (authErr || !created.user) {
    return NextResponse.json({
      message: "If this email can be registered, a verification code has been sent.",
    });
  }

  const userId = created.user.id;
  const { error: profErr } = await admin.from("profiles").insert({
    user_id: userId,
    email_lower: parsed.data.email,
    full_name: parsed.data.fullName,
    username,
    role_id: 1,
    email_verified: false,
  });

  if (profErr) {
    await admin.auth.admin.deleteUser(userId);
    return NextResponse.json({ error: "Unable to complete registration." }, { status: 409 });
  }

  await admin.from("policy_acceptances").insert({
    user_id: userId,
    policy: "privacy_policy",
    version: parsed.data.policyVersion,
  });

  try {
    const { code } = await issueOtp(userId, "signup_verify");
    await admin.from("email_queue").insert({
      recipient_email: parsed.data.email,
      template: "otp_verify",
      payload_json: { otp_code: code },
    });
  } catch {
    // Keep uniform response
  }

  return NextResponse.json({
    message: "If this email can be registered, a verification code has been sent.",
  });
}
