import { IncomingMessage } from 'node:http';

interface RateBucket {
  timestamps: number[];
}

const RATE_BUCKETS = new Map<string, RateBucket>();
const MAX_TRACKED_KEYS = 5000;

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSec: number;
}

export function getClientIp(req: any): string {
  const xff = req?.headers?.['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim().slice(0, 64);
  }
  const realIp = req?.headers?.['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) {
    return realIp.trim().slice(0, 64);
  }
  const remote = req?.socket?.remoteAddress || req?.ip || 'unknown';
  return String(remote).slice(0, 64);
}

export function checkRateLimit(
  req: any,
  bucketName: string,
  maxRequests: number,
  windowMs: number
): RateLimitResult {
  const now = Date.now();
  const ip = getClientIp(req);
  const key = `${bucketName}:${ip}`;

  if (RATE_BUCKETS.size > MAX_TRACKED_KEYS) {
    for (const [k, v] of RATE_BUCKETS.entries()) {
      const fresh = v.timestamps.filter((t) => now - t < windowMs);
      if (fresh.length === 0) {
        RATE_BUCKETS.delete(k);
      } else {
        v.timestamps = fresh;
      }
    }
  }

  const bucket = RATE_BUCKETS.get(key) || { timestamps: [] };
  const recent = bucket.timestamps.filter((t) => now - t < windowMs);

  if (recent.length >= maxRequests) {
    const oldest = recent[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    bucket.timestamps = recent;
    RATE_BUCKETS.set(key, bucket);
    return {
      allowed: false,
      limit: maxRequests,
      remaining: 0,
      retryAfterSec,
    };
  }

  recent.push(now);
  bucket.timestamps = recent;
  RATE_BUCKETS.set(key, bucket);
  return {
    allowed: true,
    limit: maxRequests,
    remaining: Math.max(0, maxRequests - recent.length),
    retryAfterSec: 0,
  };
}

function normalizeHost(rawHost: string): string {
  return rawHost.split(',')[0].trim().toLowerCase();
}

export function verifyAllowedOrigin(req: any): { ok: boolean; reason?: string } {
  const rawOrigin = String(req?.headers?.origin || '').trim();
  // Non-browser clients (curl, server scripts, IoT weighbridge) do not send an Origin header
  if (!rawOrigin) {
    return { ok: true };
  }

  if (rawOrigin === 'null') {
    return { ok: false, reason: 'Origin null refusée.' };
  }

  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(rawOrigin);
  } catch {
    return { ok: false, reason: 'En-tête Origin invalide.' };
  }

  if (parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') {
    return { ok: false, reason: 'Protocole Origin non autorisé.' };
  }

  const originHost = parsedOrigin.host.toLowerCase();
  const allowedHosts = new Set<string>();

  const fwdHost = String(req?.headers?.['x-forwarded-host'] || '').trim();
  const directHost = String(req?.headers?.host || '').trim();
  if (fwdHost) allowedHosts.add(normalizeHost(fwdHost));
  if (directHost) allowedHosts.add(normalizeHost(directHost));

  for (const envHost of [
    process.env.APP_URL,
    process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : '',
    process.env.VERCEL_PROJECT_PRODUCTION_URL
      ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
      : '',
  ]) {
    if (!envHost || envHost === 'MY_APP_URL') continue;
    try {
      const parsedEnv = new URL(envHost.startsWith('http') ? envHost : `https://${envHost}`);
      allowedHosts.add(parsedEnv.host.toLowerCase());
    } catch {
      // Ignore malformed optional env URL
    }
  }

  if (allowedHosts.size === 0 || !allowedHosts.has(originHost)) {
    return { ok: false, reason: 'Origine cross-domain non autorisée.' };
  }

  return { ok: true };
}

export function sanitizeControlChars(raw: unknown, maxLen: number): string {
  if (raw === null || raw === undefined) return '';
  return String(raw)
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function isValidSafeId(raw: unknown, maxLen: number = 100): boolean {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > maxLen) return false;
  return /^[A-Za-z0-9._:-]+$/.test(trimmed);
}

export type NodeHttpReq = IncomingMessage & { body?: any; ip?: string };
