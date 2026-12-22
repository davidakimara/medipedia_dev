import crypto from "node:crypto";

function requireSecret(envName: string): string {
  const val = process.env[envName];
  if (!val || val.length < 32) {
    throw new Error(`Missing or weak server secret: ${envName}`);
  }
  return val;
}

export function generateSixDigitOtp(): string {
  const n = crypto.randomInt(0, 1_000_000);
  return n.toString().padStart(6, "0");
}

export function hmacOtp(userId: string, purpose: string, code: string): string {
  const key = requireSecret("OTP_HMAC_SECRET");
  return crypto
    .createHmac("sha256", key)
    .update(`${userId}:${purpose}:${code}`)
    .digest("hex");
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function hashIp(ip: string | null): string | null {
  if (!ip) return null;
  const salt = requireSecret("LOG_HASH_SALT");
  return crypto.createHmac("sha256", salt).update(ip).digest("hex").slice(0, 24);
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}
