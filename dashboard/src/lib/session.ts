import crypto from "crypto";
import type { OperatorSessionInfo } from "./types";

export const OPERATOR_COOKIE_NAME = "afw_operator_sid";
const MAX_SESSIONS = 128;

interface StoredOperatorSession {
  sessionId: string;
  operatorId: string;
  engineOperatorToken: string;
  expiresAtEpoch: number; // seconds
}

// Keep ephemeral signing secret stable across module reloads inside the same Node process.
const globalState = globalThis as unknown as {
  __afwSessionSecret?: string;
  __afwOperatorSessions?: Map<string, StoredOperatorSession>;
};

function getSigningSecret(): string {
  const configured = process.env.AGENTFIREWALL_BFF_SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return configured;
  }
  if (!globalState.__afwSessionSecret) {
    globalState.__afwSessionSecret = crypto.randomBytes(32).toString("base64url");
  }
  return globalState.__afwSessionSecret;
}

function getSessionMap(): Map<string, StoredOperatorSession> {
  if (!globalState.__afwOperatorSessions) {
    globalState.__afwOperatorSessions = new Map();
  }
  return globalState.__afwOperatorSessions;
}

function pruneExpired(nowSec: number): void {
  const map = getSessionMap();
  for (const [id, rec] of map.entries()) {
    if (rec.expiresAtEpoch <= nowSec) {
      map.delete(id);
    }
  }
}

function signId(sessionId: string): string {
  const mac = crypto
    .createHmac("sha256", getSigningSecret())
    .update(sessionId)
    .digest("base64url");
  return `${sessionId}.${mac}`;
}

export function verifySignedCookie(cookieValue: string | undefined | null): string | null {
  if (!cookieValue || typeof cookieValue !== "string") return null;
  const dot = cookieValue.indexOf(".");
  if (dot <= 0 || dot >= cookieValue.length - 1) return null;
  const sid = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);
  const expected = crypto
    .createHmac("sha256", getSigningSecret())
    .update(sid)
    .digest("base64url");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return null;
  if (!crypto.timingSafeEqual(a, b)) return null;
  return sid;
}

export function createOperatorBffSession(params: {
  operatorId: string;
  engineOperatorToken: string;
  expiresAtEpoch: number;
}): { cookieValue: string; info: OperatorSessionInfo } {
  const nowSec = Math.floor(Date.now() / 1000);
  pruneExpired(nowSec);
  const map = getSessionMap();
  if (map.size >= MAX_SESSIONS) {
    // Evict oldest session safely instead of allowing unbounded growth.
    const oldestKey = map.keys().next().value;
    if (oldestKey) map.delete(oldestKey);
  }
  const sessionId = crypto.randomBytes(24).toString("base64url");
  map.set(sessionId, {
    sessionId,
    operatorId: params.operatorId,
    engineOperatorToken: params.engineOperatorToken,
    expiresAtEpoch: params.expiresAtEpoch,
  });
  return {
    cookieValue: signId(sessionId),
    info: {
      authenticated: true,
      operatorId: params.operatorId,
      expiresAtEpoch: params.expiresAtEpoch,
    },
  };
}

export function getOperatorBffSession(
  cookieValue: string | undefined | null
): StoredOperatorSession | null {
  const sid = verifySignedCookie(cookieValue);
  if (!sid) return null;
  const nowSec = Date.now() / 1000;
  pruneExpired(nowSec);
  const rec = getSessionMap().get(sid);
  if (!rec || rec.expiresAtEpoch <= nowSec) {
    getSessionMap().delete(sid);
    return null;
  }
  return rec;
}

export function getOperatorInfo(
  cookieValue: string | undefined | null
): OperatorSessionInfo {
  const rec = getOperatorBffSession(cookieValue);
  if (!rec) {
    return { authenticated: false, operatorId: null, expiresAtEpoch: null };
  }
  return {
    authenticated: true,
    operatorId: rec.operatorId,
    expiresAtEpoch: rec.expiresAtEpoch,
  };
}

export function destroyOperatorBffSession(
  cookieValue: string | undefined | null
): string | null {
  const sid = verifySignedCookie(cookieValue);
  if (!sid) return null;
  const map = getSessionMap();
  const rec = map.get(sid);
  map.delete(sid);
  return rec ? rec.engineOperatorToken : null;
}

export function parseCookieHeader(header: string | null, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim();
    if (k === name) {
      try {
        return decodeURIComponent(trimmed.slice(eq + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function buildOperatorCookieHeader(cookieValue: string, maxAgeSeconds: number): string {
  const maxAge = Math.max(0, Math.floor(maxAgeSeconds));
  const secureFlag = process.env.NODE_ENV === "production" && process.env.AGENTFIREWALL_COOKIE_SECURE === "1"
    ? "; Secure"
    : "";
  return `${OPERATOR_COOKIE_NAME}=${encodeURIComponent(cookieValue)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secureFlag}`;
}

export function buildClearOperatorCookieHeader(): string {
  const secureFlag = process.env.NODE_ENV === "production" && process.env.AGENTFIREWALL_COOKIE_SECURE === "1"
    ? "; Secure"
    : "";
  return `${OPERATOR_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secureFlag}`;
}
