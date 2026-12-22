import { NextResponse } from "next/server";
import { verifyServerSession, type VerifiedSession } from "./session";

export async function requireSuperAdmin(
  options?: { touchActivity?: boolean }
): Promise<{ ok: true; session: VerifiedSession } | { ok: false; response: NextResponse }> {
  const session = await verifyServerSession("admin", options);
  if (!session || session.roleName !== "super_admin") {
    return {
      ok: false,
      response: NextResponse.json({ error: "Not found" }, { status: 404 }),
    };
  }
  return { ok: true, session };
}
