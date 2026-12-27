/**
 * Same-origin, Host-allowlist (anti-DNS-rebinding), & custom-header CSRF protection for BFF routes.
 */

const ALLOWED_LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

function getAllowedHosts(): Set<string> {
  const hosts = new Set(ALLOWED_LOCAL_HOSTS);
  const extra = process.env.AGENTFIREWALL_DASHBOARD_ALLOWED_HOSTS;
  if (extra) {
    for (const h of extra.split(",")) {
      const clean = h.trim().toLowerCase();
      if (clean) hosts.add(clean);
    }
  }
  return hosts;
}

export function validateCsrfRequest(request: Request): { ok: boolean; reason?: string } {
  let requestUrl: URL;
  try {
    requestUrl = new URL(request.url);
  } catch {
    return { ok: false, reason: "Malformed request URL" };
  }

  // Anti-DNS-rebinding Host validation (rejects attacker domains pointing to 127.0.0.1).
  const allowedHosts = getAllowedHosts();
  if (!allowedHosts.has(requestUrl.hostname.toLowerCase())) {
    return { ok: false, reason: `Disallowed Host header: ${requestUrl.hostname}` };
  }

  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { ok: true };
  }

  // Require custom non-simple header (browsers prevent cross-site forms from setting it).
  const csrfHeader = request.headers.get("x-afw-csrf");
  if (csrfHeader !== "1") {
    return { ok: false, reason: "Missing required X-AFW-CSRF header" };
  }

  const secFetchSite = request.headers.get("sec-fetch-site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return { ok: false, reason: `Cross-site request rejected (Sec-Fetch-Site: ${secFetchSite})` };
  }

  const origin = request.headers.get("origin");
  if (origin) {
    let originUrl: URL;
    try {
      originUrl = new URL(origin);
    } catch {
      return { ok: false, reason: "Malformed Origin header" };
    }
    const sameOriginHost = originUrl.protocol === requestUrl.protocol && originUrl.host === requestUrl.host;
    const bothLocalSamePort =
      originUrl.protocol === requestUrl.protocol &&
      ALLOWED_LOCAL_HOSTS.has(originUrl.hostname.toLowerCase()) &&
      ALLOWED_LOCAL_HOSTS.has(requestUrl.hostname.toLowerCase()) &&
      originUrl.port === requestUrl.port;
    if (!sameOriginHost && !bothLocalSamePort) {
      return { ok: false, reason: `Origin mismatch rejected: ${originUrl.origin}` };
    }
  }

  return { ok: true };
}
