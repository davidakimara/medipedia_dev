# MediPedia Auth Implementation

This archive contains the authentication and account-security implementation files for MediPedia (Next.js App Router + TypeScript + Supabase Auth/PostgreSQL + Zod).

## Included Files
- `supabase/migrations/20261222000000_auth_security.sql`
- `src/lib/auth/validation.ts`
- `src/lib/auth/crypto.ts`
- `src/lib/auth/session.ts`
- `src/lib/auth/admin-guard.ts`
- `src/lib/auth/rate-limit.ts`
- `src/lib/auth/otp.ts`
- `src/app/api/auth/register/route.ts`
- `src/app/api/auth/login/route.ts`

## Required Server Environment Variables
- `NEXT_PUBLIC_SUPABASE_URL`
- `NEXT_PUBLIC_SUPABASE_ANON_KEY`
- `SUPABASE_SERVICE_ROLE_KEY` (server-only)
- `OTP_HMAC_SECRET` (>= 32 chars, server-only)
- `LOG_HASH_SALT` (>= 32 chars, server-only)
