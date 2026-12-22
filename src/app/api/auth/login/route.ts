import { NextRequest, NextResponse } from "next/server";
import { createClient } from "@supabase/supabase-js";
import { createAdminClient } from "@/lib/supabase/admin";
import { loginSchema, parseIdentifier, sanitizeReturnPath } from "@/lib/auth/validation";
import { checkRateLimit } from "@/lib/auth/rate-limit";
import { createServerSession } from "@/lib/auth/session";
import { hashIp } from "@/lib/auth/crypto";

const GENERIC_ERR = "Email or password is incorrect.";

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null;
  const ipAllowed = await checkRateLimit(`login:ip:${hashIp(ip) ?? "unknown"}`, 3600, 100);
  if (!ipAllowed) {
    return NextResponse.json({ error: "Too many login attempts. Try again later." }, { status: 429 });
  }

  const parsed = loginSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: GENERIC_ERR }, { status: 400 });
  }

  const admin = createAdminClient();
  const ident = parseIdentifier(parsed.data.identifier);

  const { data: profile } = await admin
    .from("profiles")
    .select("user_id, email_lower, email_verified, is_suspended, role_id, roles!inner(name)")
    .eq(ident.kind === "email" ? "email_lower" : "username", ident.value)
    .maybeSingle();

  if (!profile) {
    return NextResponse.json({ error: GENERIC_ERR }, { status: 401 });
  }

  const now = new Date();
  const { data: lock } = await admin
    .from("account_lockouts")
    .select("failed_login_count, login_window_started_at, login_locked_until")
    .eq("user_id", profile.user_id)
    .maybeSingle();

  if (lock?.login_locked_until && new Date(lock.login_locked_until) > now) {
    return NextResponse.json(
      { error: "Account temporarily locked due to repeated failed attempts." },
      { status: 423 }
    );
  }

  const authClient = createClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    { auth: { persistSession: false, autoRefreshToken: false } }
  );

  const { error: signInErr } = await authClient.auth.signInWithPassword({
    email: profile.email_lower,
    password: parsed.data.password,
  });

  if (signInErr) {
    const windowStart =
      lock?.login_window_started_at &&
      now.getTime() - new Date(lock.login_window_started_at).getTime() <= 15 * 60 * 1000
        ? lock.login_window_started_at
        : now.toISOString();
    const nextCount =
      windowStart === lock?.login_window_started_at ? (lock?.failed_login_count ?? 0) + 1 : 1;
    const lockUntil =
      nextCount >= 5 ? new Date(now.getTime() + 15 * 60 * 1000).toISOString() : null;

    await admin.from("account_lockouts").upsert({
      user_id: profile.user_id,
      failed_login_count: nextCount,
      login_window_started_at: windowStart,
      login_locked_until: lockUntil,
      updated_at: now.toISOString(),
    });

    await admin.from("auth_audit_logs").insert({
      actor_user_id: profile.user_id,
      event_type: "student_login",
      outcome: "failure",
      ip_hash: hashIp(ip),
    });

    return NextResponse.json({ error: GENERIC_ERR }, { status: 401 });
  }

  if (!profile.email_verified) {
    return NextResponse.json(
      { error: "Please verify your email address before signing in.", verificationRequired: true },
      { status: 403 }
    );
  }

  if (profile.is_suspended) {
    return NextResponse.json({ error: GENERIC_ERR }, { status: 403 });
  }

  await admin.from("account_lockouts").upsert({
    user_id: profile.user_id,
    failed_login_count: 0,
    login_window_started_at: null,
    login_locked_until: null,
    updated_at: now.toISOString(),
  });

  const redirectTo = sanitizeReturnPath(parsed.data.next);
  const res = NextResponse.json({ ok: true, redirectTo });

  await createServerSession({
    userId: profile.user_id,
    scope: "student",
    ip,
    userAgent: req.headers.get("user-agent"),
    res,
  });

  await admin.from("auth_audit_logs").insert({
    actor_user_id: profile.user_id,
    event_type: "student_login",
    outcome: "success",
    ip_hash: hashIp(ip),
  });

  return res;
}
