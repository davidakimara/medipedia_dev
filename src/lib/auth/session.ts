import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createAdminClient } from "@/lib/supabase/admin";
import { generateOpaqueToken, hashIp, sha256Hex } from "./crypto";

export const STUDENT_COOKIE = "mp_sid";
export const ADMIN_COOKIE = "mp_aid";

const STUDENT_IDLE_MS = 2 * 60 * 60 * 1000;
const STUDENT_ABS_MS = 14 * 24 * 60 * 60 * 1000;
const ADMIN_IDLE_MS = 20 * 60 * 1000;
const ADMIN_ABS_MS = 8 * 60 * 60 * 1000;

export interface VerifiedSession {
  sessionId: string;
  userId: string;
  scope: "student" | "admin";
  roleName: string;
  createdAt: string;
  lastActiveAt: string;
  expiresAt: string;
  warningDueInMs: number | null;
}

export async function createServerSession(params: {
  userId: string;
  scope: "student" | "admin";
  ip: string | null;
  userAgent: string | null;
  res: NextResponse;
}): Promise<void> {
  const admin = createAdminClient();
  const rawToken = generateOpaqueToken(32);
  const sessionHash = sha256Hex(rawToken);
  const now = new Date();
  const absMs = params.scope === "admin" ? ADMIN_ABS_MS : STUDENT_ABS_MS;
  const expiresAt = new Date(now.getTime() + absMs);

  const { data, error } = await admin
    .from("app_sessions")
    .insert({
      user_id: params.userId,
      session_hash: sessionHash,
      scope: params.scope,
      ip_hash: hashIp(params.ip),
      user_agent_hash: params.userAgent ? sha256Hex(params.userAgent).slice(0, 24) : null,
      created_at: now.toISOString(),
      last_active_at: now.toISOString(),
      expires_at: expiresAt.toISOString(),
    })
    .select("id")
    .single();

  if (error || !data) {
    throw new Error("Failed to create session");
  }

  const cookieName = params.scope === "admin" ? ADMIN_COOKIE : STUDENT_COOKIE;
  params.res.cookies.set(cookieName, rawToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: params.scope === "admin" ? "/api/admin" : "/",
    maxAge: Math.floor(absMs / 1000),
  });
}

export async function verifyServerSession(
  expectedScope: "student" | "admin",
  options?: { touchActivity?: boolean }
): Promise<VerifiedSession | null> {
  const cookieStore = await cookies();
  const cookieName = expectedScope === "admin" ? ADMIN_COOKIE : STUDENT_COOKIE;
  const raw = cookieStore.get(cookieName)?.value;
  if (!raw) return null;

  const admin = createAdminClient();
  const sessionHash = sha256Hex(raw);

  const { data: sess } = await admin
    .from("app_sessions")
    .select("id, user_id, scope, created_at, last_active_at, expires_at, revoked_at")
    .eq("session_hash", sessionHash)
    .eq("scope", expectedScope)
    .is("revoked_at", null)
    .maybeSingle();

  if (!sess) return null;

  const now = Date.now();
  const lastActive = new Date(sess.last_active_at).getTime();
  const absExpires = new Date(sess.expires_at).getTime();
  const idleMs = expectedScope === "admin" ? ADMIN_IDLE_MS : STUDENT_IDLE_MS;
  const idleDeadline = lastActive + idleMs;

  if (now >= absExpires || now >= idleDeadline) {
    await admin
      .from("app_sessions")
      .update({ revoked_at: new Date().toISOString() })
      .eq("id", sess.id);
    return null;
  }

  const { data: profile } = await admin
    .from("profiles")
    .select("role_id, email_verified, is_suspended, roles!inner(name)")
    .eq("user_id", sess.user_id)
    .single();

  if (!profile || !profile.email_verified || profile.is_suspended) return null;
  const roleName = (profile.roles as unknown as { name: string }).name;
  if (expectedScope === "admin" && roleName !== "super_admin") return null;

  if (options?.touchActivity !== false) {
    await admin
      .from("app_sessions")
      .update({ last_active_at: new Date().toISOString() })
      .eq("id", sess.id);
  }

  const warningDueInMs =
    expectedScope === "admin" ? Math.max(0, idleDeadline - now) : null;

  return {
    sessionId: sess.id,
    userId: sess.user_id,
    scope: expectedScope,
    roleName,
    createdAt: sess.created_at,
    lastActiveAt: sess.last_active_at,
    expiresAt: sess.expires_at,
    warningDueInMs,
  };
}

export async function revokeAllUserSessions(userId: string, scope?: "student" | "admin"): Promise<void> {
  const admin = createAdminClient();
  let q = admin
    .from("app_sessions")
    .update({ revoked_at: new Date().toISOString() })
    .eq("user_id", userId)
    .is("revoked_at", null);
  if (scope) q = q.eq("scope", scope);
  await q;
}
