import { z } from "zod";

export const RESERVED_USERNAMES = new Set([
  "admin",
  "support",
  "medrevbank",
  "medipedia",
  "moderator",
  "root",
  "null",
  "api",
]);

export function normalizeEmail(input: string): string {
  return input.trim().toLowerCase();
}

export function normalizeUsername(input: string): string {
  return input.trim().replace(/^@+/, "").toLowerCase();
}

export function parseIdentifier(raw: string): { kind: "email" | "username"; value: string } {
  const trimmed = raw.trim();
  const withoutAt = trimmed.replace(/^@+/, "");
  const looksLikeEmail =
    trimmed.includes("@") &&
    !trimmed.startsWith("@") &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
  if (looksLikeEmail) {
    return { kind: "email", value: trimmed.toLowerCase() };
  }
  return { kind: "username", value: withoutAt.toLowerCase() };
}

export const usernameSchema = z
  .string()
  .transform(normalizeUsername)
  .refine(
    (v) => /^[a-z0-9](?:[a-z0-9]|_(?!_)){1,18}[a-z0-9]$/.test(v),
    "Username must be 3-20 characters using letters, numbers, and single non-edge underscores."
  )
  .refine((v) => !RESERVED_USERNAMES.has(v), "This username is reserved.");

export const passwordSchema = z
  .string()
  .min(8, "Password must be at least 8 characters.")
  .max(128, "Password must be at most 128 characters.")
  .refine((p) => /[A-Z]/.test(p), "Password must contain at least one uppercase letter.")
  .refine((p) => /\d/.test(p), "Password must contain at least one number.")
  .refine((p) => /[^A-Za-z0-9]/.test(p), "Password must contain at least one symbol.");

export const otpSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, "Verification code must be 6 digits.");

export const registerSchema = z
  .object({
    email: z.string().trim().email().max(254).transform(normalizeEmail),
    password: passwordSchema,
    confirmPassword: z.string(),
    fullName: z.string().trim().min(1).max(60),
    username: usernameSchema.optional(),
    privacyAccepted: z.literal(true, {
      errorMap: () => ({ message: "You must accept the Privacy Policy to register." }),
    }),
    policyVersion: z.string().trim().min(1).max(32),
    next: z.string().optional(),
  })
  .refine((d) => d.password === d.confirmPassword, {
    path: ["confirmPassword"],
    message: "Passwords do not match.",
  });

export const loginSchema = z.object({
  identifier: z.string().trim().min(1).max(254),
  password: z.string().min(1).max(128),
  next: z.string().optional(),
});

export const forgotPasswordSchema = z.object({
  identifier: z.string().trim().min(1).max(254),
});

export const resetPasswordSchema = z
  .object({
    resetToken: z.string().trim().min(32).max(256),
    newPassword: passwordSchema,
    confirmPassword: z.string(),
  })
  .refine((d) => d.newPassword === d.confirmPassword, {
    path: ["confirmPassword"],
    message: "Passwords do not match.",
  });

export async function isPasswordBreached(password: string): Promise<boolean> {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  const prefix = hex.slice(0, 5);
  const suffix = hex.slice(5);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true", "User-Agent": "MediPedia-Auth" },
      signal: controller.signal,
      cache: "no-store",
    });
    if (!res.ok) return false;
    const text = await res.text();
    return text.split("\n").some((line) => line.split(":")[0]?.trim() === suffix);
  } finally {
    clearTimeout(timer);
  }
}

export function sanitizeReturnPath(candidate: string | undefined): string {
  if (!candidate) return "/";
  if (!candidate.startsWith("/") || candidate.startsWith("//")) return "/";
  if (candidate.startsWith("/admin")) return "/";
  return candidate;
}
