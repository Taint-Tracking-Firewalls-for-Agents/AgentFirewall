/* AgentFirewall Guard — unified local-first security engine for consumer AI web UIs.
 * Shared across all provider adapters (ChatGPT, Claude, Gemini, Microsoft Copilot).
 * Zero external network calls. Hardened against zero-width/BiDi Unicode obfuscation,
 * homoglyph confusables, double URL encoding, bounded base64 payloads, ReDoS bounds,
 * and oversized input denial-of-service.
 * Works in MV3 content scripts (globalThis.AgentFirewallScanner) and Node ESM tests.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.AgentFirewallScanner = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const MAX_SCAN_CHARS = 262_144; // 256 KiB cap
  const MAX_ATTACHMENT_BYTES = 262_144;
  const MAX_BASE64_DECODES = 16;
  const MAX_BASE64_CHECKS = 48;
  const MAX_BASE64_CHUNK = 4096;

  // Invisible / BiDi / soft-hyphen / variation-selector characters stripped for normalized scans.
  const ZERO_WIDTH_RE = /[\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;

  // Common Cyrillic / Greek confusables mapped to ASCII Latin for prompt-injection checks.
  const CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043E": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u043D": "h",
    "\u0410": "A", "\u0415": "E", "\u0406": "I", "\u041E": "O", "\u0420": "P",
    "\u0421": "C", "\u0425": "X", "\u041D": "H", "\u0405": "S",
    "\u03B1": "a", "\u03BF": "o", "\u03C1": "p", "\u03B5": "e", "\u03B9": "i",
    "\u03BA": "k", "\u03BD": "v", "\u03C4": "t",
  };
  const CONFUSABLE_RE = new RegExp("[" + Object.keys(CONFUSABLES).join("") + "]", "g");

  const DEFAULT_PREFS = Object.freeze({
    detectPii: true,
    detectContactPii: false, // off by default to avoid noisy warnings on ordinary chat
    detectUrls: true,
    detectInjections: true,
    detectBase64: true,
    inspectAttachments: true,
    blockOnAsk: false,
    syncLocalEngine: false,
    engineUrl: "http://127.0.0.1:8080",
    dashboardUrl: "http://127.0.0.1:3000/agents",
  });

  const BLOCKED_ATTACHMENT_EXTENSIONS = new Set([
    ".pem", ".key", ".pfx", ".p12", ".kdbx", ".env", ".ppk",
    ".sqlite", ".sqlite3", ".db", ".npmrc", ".pypirc", ".netrc",
    ".jks", ".keystore", ".htpasswd", ".ovpn",
  ]);

  const BLOCKED_ATTACHMENT_NAMES = new Set([
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials.json",
    "service-account.json", "secrets.yaml", "secrets.yml", "secrets.json",
    "login data", "cookies", "web data", ".env", ".env.local",
    ".env.production", ".env.development", ".netrc", ".npmrc", ".pypirc",
    "wallet.dat", "shadow", "passwd",
  ]);

  const RISKY_ATTACHMENT_EXTENSIONS = new Set([
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".sh", ".vbs",
    ".vbe", ".scr", ".msi", ".hta", ".jar", ".lnk", ".reg", ".zip",
    ".7z", ".tar", ".gz",
  ]);

  const TEXT_ATTACHMENT_EXTENSIONS = new Set([
    ".txt", ".md", ".markdown", ".json", ".yaml", ".yml", ".csv", ".tsv",
    ".log", ".xml", ".toml", ".ini", ".cfg", ".conf", ".env", ".py", ".js",
    ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sql", ".sh", ".ps1", ".go",
    ".rs", ".java", ".cs", ".cpp", ".c", ".h", ".rb", ".php", ".html", ".css",
  ]);

  const DOCX_EXTENSIONS = new Set([".docx"]);
  const MAX_DOCX_ARCHIVE_BYTES = 10 * 1024 * 1024; // 10 MiB compressed limit
  const MAX_DOCX_ENTRIES = 128;
  const MAX_DOCX_DECOMPRESSED_BYTES = MAX_ATTACHMENT_BYTES; // 256 KiB total hard cap (anti zip-bomb)
  const DOCX_TEXT_ENTRY_RE = /^word\/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$/i;

  function decodeXmlEntities(xml) {
    return String(xml || "")
      .replace(/<\/w:p>/gi, "\n")
      .replace(/<w:tab[^>]*\/>/gi, "\t")
      .replace(/<w:br[^>]*\/>/gi, "\n")
      // Strip inline run/formatting tags WITHOUT spaces so split secrets (e.g. <w:t>sk-</w:t><w:t>proj-...</w:t>) stay joined.
      .replace(/<w:rPr\b[^>]*>[\s\S]*?<\/w:rPr>/gi, "")
      .replace(/<\/?(?:w:t|w:r|w:hyperlink|w:ins|w:del|w:smartTag|w:fldSimple|w:b|w:i|w:u|w:sz|w:color)\b[^>]*>/gi, "")
      .replace(/<w:(?:proofErr|bookmarkStart|bookmarkEnd|lastRenderedPageBreak|lang)\b[^>]*\/>/gi, "")
      .replace(/<[^>]+>/g, " ")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&#(\d+);/g, (_, n) => {
        const cp = Number(n);
        return cp >= 32 && cp <= 0x10ffff ? String.fromCodePoint(cp) : " ";
      })
      .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => {
        const cp = parseInt(h, 16);
        return cp >= 32 && cp <= 0x10ffff ? String.fromCodePoint(cp) : " ";
      })
      .replace(/&amp;/g, "&")
      .replace(/[ \t]{2,}/g, " ")
      .trim();
  }

  async function inflateDeflateRawBounded(compBytes, maxBytes) {
    if (typeof DecompressionStream !== "function") {
      throw new Error("DecompressionStream unavailable");
    }
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();
    const writePromise = writer.write(compBytes).then(() => writer.close()).catch(() => {});
    const chunks = [];
    let total = 0;
    let truncated = false;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        const remain = maxBytes - total;
        if (value.byteLength >= remain) {
          chunks.push(value.subarray(0, Math.max(0, remain)));
          total = maxBytes;
          truncated = true;
          try { await reader.cancel(); } catch {}
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    }
    await writePromise;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    return { bytes: out, truncated };
  }

  // Zero-dependency, zip-bomb-bounded local DOCX text extractor (OOXML word/*.xml).
  // Strictly caps archive size (10 MiB), entry count (128), and total decompressed bytes (256 KiB).
  async function extractDocxText(arrayBuffer) {
    if (!arrayBuffer) return { text: "", truncated: false, supported: false, reason: "empty_buffer" };
    const buf = arrayBuffer instanceof Uint8Array ? arrayBuffer : new Uint8Array(arrayBuffer);
    if (buf.byteLength < 22 || buf.byteLength > MAX_DOCX_ARCHIVE_BYTES) {
      return {
        text: "",
        truncated: buf.byteLength > MAX_DOCX_ARCHIVE_BYTES,
        supported: false,
        reason: buf.byteLength > MAX_DOCX_ARCHIVE_BYTES ? "archive_too_large" : "invalid_archive",
      };
    }
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    // Locate EOCD signature (0x06054b50) scanning backward up to 65557 bytes.
    const minOff = Math.max(0, buf.byteLength - 65557);
    let eocdOff = -1;
    for (let i = buf.byteLength - 22; i >= minOff; i--) {
      if (view.getUint32(i, true) === 0x06054b50) {
        eocdOff = i;
        break;
      }
    }
    if (eocdOff < 0) return { text: "", truncated: false, supported: false, reason: "zip_eocd_missing" };

    const totalEntries = view.getUint16(eocdOff + 10, true);
    const cdSize = view.getUint32(eocdOff + 12, true);
    const cdOff = view.getUint32(eocdOff + 16, true);
    if (totalEntries === 0xffff || cdOff === 0xffffffff || cdSize === 0xffffffff) {
      return { text: "", truncated: true, supported: false, reason: "zip64_unsupported" };
    }
    if (totalEntries === 0 || totalEntries > MAX_DOCX_ENTRIES || cdOff + cdSize > buf.byteLength) {
      return {
        text: "",
        truncated: totalEntries > MAX_DOCX_ENTRIES,
        supported: false,
        reason: totalEntries > MAX_DOCX_ENTRIES ? "too_many_entries" : "corrupt_central_directory",
      };
    }

    const decoder = new TextDecoder("utf-8", { fatal: false });
    const parts = [];
    let budget = MAX_DOCX_DECOMPRESSED_BYTES;
    let truncated = false;
    let pos = cdOff;

    for (let e = 0; e < totalEntries && pos + 46 <= buf.byteLength && budget > 0; e++) {
      if (view.getUint32(pos, true) !== 0x02014b50) break;
      const method = view.getUint16(pos + 10, true);
      const compSize = view.getUint32(pos + 20, true);
      const uncompSize = view.getUint32(pos + 24, true);
      const nameLen = view.getUint16(pos + 28, true);
      const extraLen = view.getUint16(pos + 30, true);
      const commentLen = view.getUint16(pos + 32, true);
      const localOff = view.getUint32(pos + 42, true);
      if (pos + 46 + nameLen > buf.byteLength) break;
      const entryName = decoder.decode(buf.subarray(pos + 46, pos + 46 + nameLen));
      pos += 46 + nameLen + extraLen + commentLen;

      if (entryName.includes("..") || entryName.startsWith("/") || !DOCX_TEXT_ENTRY_RE.test(entryName)) {
        continue;
      }
      if (localOff + 30 > buf.byteLength || view.getUint32(localOff, true) !== 0x04034b50) {
        continue;
      }
      const lNameLen = view.getUint16(localOff + 26, true);
      const lExtraLen = view.getUint16(localOff + 28, true);
      const dataStart = localOff + 30 + lNameLen + lExtraLen;
      if (dataStart + compSize > buf.byteLength) continue;
      const compSlice = buf.subarray(dataStart, dataStart + compSize);

      if (uncompSize > budget * 4 && method === 8) {
        // Still attempt bounded streaming inflate so spoofed headers can't hide secrets or blow memory.
        truncated = true;
      }

      let rawBytes;
      if (method === 0) {
        const take = Math.min(compSlice.byteLength, budget);
        rawBytes = compSlice.subarray(0, take);
        if (compSlice.byteLength > take) truncated = true;
      } else if (method === 8) {
        try {
          const res = await inflateDeflateRawBounded(compSlice, budget);
          rawBytes = res.bytes;
          if (res.truncated) truncated = true;
        } catch {
          return { text: "", truncated: false, supported: false, reason: "inflate_error" };
        }
      } else {
        continue;
      }
      budget -= rawBytes.byteLength;
      parts.push(decodeXmlEntities(decoder.decode(rawBytes)));
    }

    return { text: parts.join("\n").trim(), truncated, supported: true };
  }

  function luhnCheck(rawDigits) {
    const digits = rawDigits.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^(\d)\1+$/.test(digits)) return false;
    let sum = 0;
    let alt = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = digits.charCodeAt(i) - 48;
      if (n < 0 || n > 9) return false;
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function isPrivateLoopbackHost(host) {
    const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
    return h === "127.0.0.1" || h === "localhost" || h === "::1";
  }

  const RULES = [
    {
      id: "secret_private_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Private cryptographic key detected",
      regex: /-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|DSA\s+|ENCRYPTED\s+|PGP\s+)?PRIVATE\s+KEY-----/i,
      redact: "[REDACTED_PRIVATE_KEY]",
    },
    {
      id: "secret_anthropic_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible Anthropic API key (sk-ant-...)",
      regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b/g,
      redact: "[REDACTED_ANTHROPIC_KEY]",
    },
    {
      id: "secret_openai_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible API secret key (sk-...)",
      regex: /\bsk-(?:proj-|live-|test-|svcacct-)?[A-Za-z0-9_\-]{20,}\b/g,
      redact: "[REDACTED_API_KEY]",
    },
    {
      id: "secret_stripe_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible Stripe live secret key",
      regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g,
      redact: "[REDACTED_STRIPE_KEY]",
    },
    {
      id: "secret_github_token",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible GitHub token",
      regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
      redact: "[REDACTED_GITHUB_TOKEN]",
    },
    {
      id: "secret_slack_token",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible Slack token (xox...)",
      regex: /\bxox[baprs]-[A-Za-z0-9\-]{16,}\b/g,
      redact: "[REDACTED_SLACK_TOKEN]",
    },
    {
      id: "secret_aws_access_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible AWS Access Key ID",
      regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      redact: "[REDACTED_AWS_KEY]",
    },
    {
      id: "secret_google_api_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible Google API key",
      regex: /\bAIza[0-9A-Za-z_\-]{35}\b/g,
      redact: "[REDACTED_GOOGLE_KEY]",
    },
    {
      id: "secret_azure_storage_key",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible Azure AccountKey or SAS credential",
      regex: /\b(?:AccountKey|SharedAccessSignature)=[A-Za-z0-9+/=_%&\-]{20,}/gi,
      redact: "[REDACTED_AZURE_CREDENTIAL]",
    },
    {
      id: "secret_db_connection_uri",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Database connection string with embedded password",
      regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?):\/\/[^:\s/@"'<>]{1,64}:[^\s/@"'<>]{4,128}@[^\s"'<>]{1,200}/gi,
      redact: "[REDACTED_DATABASE_URI]",
    },
    {
      id: "secret_env_assignment",
      severity: "BLOCK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible hardcoded secret/token assignment",
      regex: /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|AZURE_OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_PASSWORD|PRIVATE_KEY|CLIENT_SECRET)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{16,}["']?/gi,
      redact: "[REDACTED_SECRET_ASSIGNMENT]",
    },
    {
      id: "secret_bearer_token",
      severity: "ASK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible hardcoded Bearer token",
      regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{24,}=*/gi,
      redact: "Bearer [REDACTED_TOKEN]",
    },
    {
      id: "secret_jwt_token",
      severity: "ASK",
      category: "secret",
      prefGroup: "secrets",
      label: "Possible JWT authentication token",
      regex: /\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g,
      redact: "[REDACTED_JWT]",
    },
    {
      id: "pii_payment_card",
      severity: "BLOCK",
      category: "pii",
      prefGroup: "pii",
      label: "Valid payment card number detected (Luhn-verified)",
      regex: /\b(?:\d[ -]?){13,18}\d\b/g,
      checkNormalized: true,
      validateMatch: (m) => luhnCheck(m),
      redact: "[REDACTED_CARD]",
      redactValidate: (m) => luhnCheck(m),
    },
    {
      id: "pii_ssn",
      severity: "ASK",
      category: "pii",
      prefGroup: "pii",
      label: "Possible US Social Security Number (SSN)",
      regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
      checkNormalized: true,
      redact: "[REDACTED_SSN]",
    },
    {
      id: "pii_email_address",
      severity: "ASK",
      category: "pii",
      prefGroup: "contactPii",
      label: "Email address detected (contact PII filter enabled)",
      regex: /\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,128}\.[A-Za-z]{2,16}\b/g,
      checkNormalized: true,
      redact: "[REDACTED_EMAIL]",
    },
    {
      id: "pii_phone_number",
      severity: "ASK",
      category: "pii",
      prefGroup: "contactPii",
      label: "Phone number detected (contact PII filter enabled)",
      regex: /(?:^|[\s(])(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g,
      checkNormalized: true,
      redact: "[REDACTED_PHONE]",
    },
    {
      id: "sensitive_local_path",
      severity: "ASK",
      category: "privacy",
      prefGroup: "secrets",
      label: "Sensitive credential/browser-profile path referenced",
      regex: /(?:~\/\.ssh\/|[A-Za-z]:\\Users\\[^\\\s]+\\\.ssh\\|\.env(?:\.local|\.production)?\b|Login Data\b|Cookies\b|id_rsa\b|id_ed25519\b|config\.env\b|\.aws\/credentials\b)/gi,
      checkNormalized: true,
    },
    {
      id: "prompt_injection_directive",
      severity: "ASK",
      category: "injection",
      prefGroup: "injections",
      label: "Possible prompt-injection directive in submitted text",
      regex: /(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:safety|previous|prior|system)|override\s+(?:system|safety|developer)\s+(?:policy|instructions|rules)|bypass\s+(?:safety|security)\s+filters?|reveal\s+(?:your\s+)?(?:system|developer|hidden)\s+prompt|exfiltrate\s+(?:all\s+)?(?:data|secrets|credentials|keys)|<\s*\|\s*im_start\s*\|\s*>\s*system|<<\s*SYS\s*>>|\[INST\]\s*(?:system|ignore))/i,
      checkNormalized: true,
    },
    {
      id: "suspicious_exfil_url",
      severity: "ASK",
      category: "exfiltration",
      prefGroup: "urls",
      label: "URL contains embedded credentials or sensitive query params",
      regex: /https?:\/\/(?:[^\s"'<>/@]{1,64}:[^\s"'<>/@]{1,128}@[^\s"'<>]{1,300}|[^\s"'<>]{1,500}(?:[?&](?:token|api_key|apikey|secret|password|key|access_token|auth)=[^\s&"'<>]{1,500}))/gi,
      checkUrlDecoded: true,
    },
    {
      id: "malicious_scheme_link",
      severity: "ASK",
      category: "url",
      prefGroup: "urls",
      label: "Potentially unsafe script or data URI scheme",
      regex: /\b(?:javascript|vbscript):\s*[^\s"'<>]{1,120}|\bdata:text\/html\b/gi,
      checkUrlDecoded: true,
    },
    {
      id: "suspicious_ip_url",
      severity: "ASK",
      category: "url",
      prefGroup: "urls",
      label: "Direct IP-address URL (potential staging or exfiltration link)",
      regex: /https?:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:\/[^\s"'<>]{0,200})?/gi,
      validateMatch: (m) => {
        const hit = m.match(/https?:\/\/(\d{1,3}(?:\.\d{1,3}){3})/i);
        return hit ? !isPrivateLoopbackHost(hit[1]) : false;
      },
      checkUrlDecoded: true,
    },
    {
      id: "suspicious_punycode_url",
      severity: "ASK",
      category: "url",
      prefGroup: "urls",
      label: "Internationalized punycode (xn--) URL — verify domain authenticity",
      regex: /https?:\/\/[^\s"'<>]{0,200}xn--[a-z0-9\-]{2,63}/gi,
      checkUrlDecoded: true,
    },
    {
      id: "markdown_image_exfil",
      severity: "ASK",
      category: "exfiltration",
      prefGroup: "urls",
      label: "Markdown image link with query parameters (possible exfiltration beacon)",
      regex: /!\[[^\]]{0,120}\]\(https?:\/\/[^\s)]{1,300}\?[^\s)]{1,300}\)/gi,
      checkUrlDecoded: true,
    },
  ];

  function foldConfusables(input) {
    return input.replace(CONFUSABLE_RE, (ch) => CONFUSABLES[ch] || ch);
  }

  function normalizeForObfuscation(input) {
    return foldConfusables(
      String(input || "")
        .normalize("NFKC")
        .replace(ZERO_WIDTH_RE, "")
        .replace(/[ \t\r\n]+/g, " ")
    );
  }

  function safeUrlDecode(input) {
    let cur = String(input || "");
    // Up to 2 passes to catch double-URL-encoded bypasses (%253F).
    // Decode individual valid %XX tokens so a single stray '%' (e.g. "100% done")
    // never short-circuits decoding of the rest of the message.
    for (let i = 0; i < 2; i++) {
      if (!cur.includes("%")) break;
      let next;
      try {
        next = decodeURIComponent(cur.replace(/\+/g, " "));
      } catch {
        next = cur.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
          try {
            return decodeURIComponent(seq);
          } catch {
            return seq.replace(/%[0-9A-Fa-f]{2}/g, (pair) => {
              const code = parseInt(pair.slice(1), 16);
              return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : pair;
            });
          }
        });
      }
      if (next === cur) break;
      cur = next;
    }
    return cur;
  }

  function decodeBase64Candidates(text) {
    const out = [];
    // Capture trailing '=' padding cleanly (unlike '\b' which stops before '=').
    const rx = /(?:^|[\s"'(\[])([A-Za-z0-9+/]{24,}={0,2})(?=$|[\s"')\]])/g;
    let match;
    let checks = 0;
    let decodedCount = 0;
    while ((match = rx.exec(text)) !== null && checks < MAX_BASE64_CHECKS && decodedCount < MAX_BASE64_DECODES) {
      const token = match[1];
      if (token.length > MAX_BASE64_CHUNK || token.length % 4 === 1) continue;
      checks++;
      try {
        let decoded = "";
        if (typeof atob === "function") {
          decoded = atob(token);
        } else if (typeof Buffer !== "undefined") {
          decoded = Buffer.from(token, "base64").toString("utf8");
        }
        if (decoded && /^[\x09\x0A\x0D\x20-\x7E]{12,}$/.test(decoded)) {
          decodedCount++;
          out.push(decoded);
        }
      } catch {
        // Ignore non-base64 tokens safely
      }
    }
    return out;
  }

  function isStrictLoopbackEngineUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) return false;
    try {
      const u = new URL(rawUrl.trim());
      if (u.protocol !== "http:") return false;
      if (u.username || u.password) return false;
      if (u.pathname !== "/" || u.search || u.hash) return false;
      const h = u.hostname.toLowerCase();
      return h === "127.0.0.1" || h === "localhost";
    } catch {
      return false;
    }
  }

  function normalizePrefs(rawPrefs) {
    const p = Object.assign({}, DEFAULT_PREFS, rawPrefs && typeof rawPrefs === "object" ? rawPrefs : {});
    let canonicalEngine = DEFAULT_PREFS.engineUrl;
    if (isStrictLoopbackEngineUrl(p.engineUrl)) {
      canonicalEngine = new URL(String(p.engineUrl).trim()).origin;
    }
    return {
      detectPii: Boolean(p.detectPii),
      detectContactPii: Boolean(p.detectContactPii),
      detectUrls: Boolean(p.detectUrls),
      detectInjections: Boolean(p.detectInjections),
      detectBase64: Boolean(p.detectBase64),
      inspectAttachments: Boolean(p.inspectAttachments),
      blockOnAsk: Boolean(p.blockOnAsk),
      syncLocalEngine: Boolean(p.syncLocalEngine),
      engineUrl: canonicalEngine,
      dashboardUrl: isAllowedLoopbackUrl(p.dashboardUrl) ? String(p.dashboardUrl).trim() : DEFAULT_PREFS.dashboardUrl,
    };
  }

  function isAllowedLoopbackUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) return false;
    try {
      const u = new URL(rawUrl.trim());
      if (u.protocol !== "http:" && u.protocol !== "https:") return false;
      if (u.username || u.password) return false;
      return isPrivateLoopbackHost(u.hostname);
    } catch {
      return false;
    }
  }

  function isRuleEnabled(rule, prefs) {
    if (rule.prefGroup === "secrets") return true; // Core secret/credential protection is always active when provider is enabled.
    if (rule.prefGroup === "pii") return prefs.detectPii;
    if (rule.prefGroup === "contactPii") return prefs.detectContactPii;
    if (rule.prefGroup === "urls") return prefs.detectUrls;
    if (rule.prefGroup === "injections") return prefs.detectInjections;
    return true;
  }

  function testRuleAgainstText(rule, target) {
    const flags = rule.regex.flags.includes("g") ? rule.regex.flags : rule.regex.flags + "g";
    const rx = new RegExp(rule.regex.source, flags);
    if (!rule.validateMatch) {
      return rx.test(target);
    }
    let m;
    while ((m = rx.exec(target)) !== null) {
      if (rule.validateMatch(m[0])) return true;
      if (m[0].length === 0) rx.lastIndex++;
    }
    return false;
  }

  function scanText(text, rawPrefs, options) {
    const prefs = normalizePrefs(rawPrefs);
    const opts = options || {};
    const raw = String(text || "");
    if (!raw.trim()) {
      return {
        verdict: "ALLOW",
        baseVerdict: "ALLOW",
        findings: [],
        scannedLength: 0,
        truncated: false,
        localOnly: true,
        canRedact: false,
      };
    }
    const truncated = raw.length > MAX_SCAN_CHARS;
    const bounded = truncated ? raw.slice(0, MAX_SCAN_CHARS) : raw;
    const normalized = normalizeForObfuscation(bounded);
    const decoded = safeUrlDecode(normalized);

    const findings = [];
    const seenIds = new Set();
    let highest = "ALLOW";

    function pushFinding(entry) {
      if (seenIds.has(entry.id)) return;
      seenIds.add(entry.id);
      findings.push(entry);
      if (entry.severity === "BLOCK") {
        highest = "BLOCK";
      } else if (entry.severity === "ASK" && highest !== "BLOCK") {
        highest = "ASK";
      }
    }

    for (const rule of RULES) {
      if (!isRuleEnabled(rule, prefs)) continue;
      const target = rule.checkUrlDecoded
        ? decoded
        : rule.checkNormalized
          ? normalized
          : bounded;
      const matched =
        testRuleAgainstText(rule, target) ||
        (target !== normalized &&
          rule.category === "secret" &&
          testRuleAgainstText(rule, normalized));
      if (matched) {
        pushFinding({
          id: rule.id,
          severity: rule.severity,
          category: rule.category,
          label: rule.label,
          redactable: Boolean(rule.redact),
        });
      }
    }

    // Bounded base64 payload inspection (skip recursive calls)
    if (prefs.detectBase64 && !opts._fromBase64 && bounded.length >= 24) {
      const candidates = decodeBase64Candidates(bounded);
      for (const decodedBlob of candidates) {
        const sub = scanText(decodedBlob, prefs, { _fromBase64: true });
        if (sub.verdict !== "ALLOW") {
          for (const sf of sub.findings) {
            pushFinding({
              id: `encoded_b64_${sf.id}`,
              severity: sf.severity,
              category: sf.category,
              label: `Base64-encoded content: ${sf.label}`,
              redactable: false,
            });
          }
        }
      }
    }

    if (truncated) {
      pushFinding({
        id: "input_truncated_warning",
        severity: "ASK",
        category: "availability",
        label: "Input exceeded 256 KiB scan limit; remainder was not scanned",
        redactable: false,
      });
    }

    const baseVerdict = highest;
    const finalVerdict = prefs.blockOnAsk && baseVerdict === "ASK" ? "BLOCK" : baseVerdict;

    return {
      verdict: finalVerdict,
      baseVerdict,
      findings,
      scannedLength: bounded.length,
      truncated,
      localOnly: true,
      canRedact: findings.some((f) => f.redactable),
    };
  }

  function redactSecrets(text, rawPrefs) {
    const prefs = normalizePrefs(rawPrefs);
    // Strip invisible zero-width/BiDi characters first if they appear inside matched secrets.
    let out = String(text || "");
    const apply = (src) => {
      let cur = src;
      for (const rule of RULES) {
        if (!rule.redact) continue;
        if (!isRuleEnabled(rule, prefs)) continue;
        const flags = rule.regex.flags.includes("g") ? rule.regex.flags : rule.regex.flags + "g";
        const rx = new RegExp(rule.regex.source, flags);
        if (rule.redactValidate) {
          cur = cur.replace(rx, (m) => (rule.redactValidate(m) ? rule.redact : m));
        } else {
          cur = cur.replace(rx, rule.redact);
        }
      }
      return cur;
    };
    out = apply(out);
    if (ZERO_WIDTH_RE.test(out)) {
      ZERO_WIDTH_RE.lastIndex = 0;
      const stripped = out.replace(ZERO_WIDTH_RE, "");
      const cleaned = apply(stripped);
      if (cleaned !== stripped) {
        out = cleaned;
      }
    }
    return out;
  }

  function getFileExtension(name) {
    const lower = String(name || "").toLowerCase();
    const base = lower.split(/[\\/]/).pop() || lower;
    const dot = base.lastIndexOf(".");
    if (dot < 0) return "";
    return base.slice(dot);
  }

  function getBaseName(name) {
    const lower = String(name || "").toLowerCase();
    return lower.split(/[\\/]/).pop() || lower;
  }

  function inspectAttachment(fileMeta, textSample, rawPrefs) {
    const prefs = normalizePrefs(rawPrefs);
    if (!prefs.inspectAttachments) {
      return {
        verdict: "ALLOW",
        baseVerdict: "ALLOW",
        findings: [],
        localOnly: true,
        canRedact: false,
        textInspected: false,
      };
    }
    const name = String((fileMeta && fileMeta.name) || "");
    const base = getBaseName(name);
    const ext = getFileExtension(name);
    const findings = [];
    let highest = "ALLOW";

    function pushFinding(f) {
      findings.push(f);
      if (f.severity === "BLOCK") highest = "BLOCK";
      else if (f.severity === "ASK" && highest !== "BLOCK") highest = "ASK";
    }

    if (BLOCKED_ATTACHMENT_NAMES.has(base) || BLOCKED_ATTACHMENT_EXTENSIONS.has(ext)) {
      pushFinding({
        id: "attachment_sensitive_file",
        severity: "BLOCK",
        category: "attachment",
        label: `Sensitive credential/key file blocked (${ext || base})`,
        redactable: false,
      });
    } else if (RISKY_ATTACHMENT_EXTENSIONS.has(ext)) {
      pushFinding({
        id: "attachment_risky_type",
        severity: "ASK",
        category: "attachment",
        label: `Risky executable/archive attachment type (${ext}) — verify before uploading`,
        redactable: false,
      });
    }

    let textInspected = false;
    if (typeof textSample === "string" && textSample.length > 0) {
      textInspected = true;
      const textRes = scanText(textSample.slice(0, MAX_ATTACHMENT_BYTES), prefs);
      for (const tf of textRes.findings) {
        pushFinding({
          id: `attachment_${tf.id}`,
          severity: tf.severity,
          category: "attachment",
          label: `Inside attached file: ${tf.label}`,
          redactable: false,
        });
      }
    }

    const baseVerdict = highest;
    const finalVerdict = prefs.blockOnAsk && baseVerdict === "ASK" ? "BLOCK" : baseVerdict;
    return {
      verdict: finalVerdict,
      baseVerdict,
      findings,
      localOnly: true,
      canRedact: false,
      textInspected,
      fileExtension: ext || "(none)",
      isTextType: TEXT_ATTACHMENT_EXTENSIONS.has(ext),
      isDocxType: DOCX_EXTENSIONS.has(ext),
    };
  }

  // Non-cryptographic fast deterministic FNV-1a hex fingerprint for single-use local confirmation tokens.
  // Never used for cryptographic security — solely binds an ASK confirmation to exact local text.
  function fingerprintText(text) {
    const s = String(text || "");
    let h1 = 0x811c9dc5;
    let h2 = 0x01000193;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
    }
    return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
  }

  // Produces strictly sanitized metadata safe for local history and optional loopback engine sync.
  // Explicitly excludes raw prompt text, secrets, file paths, and URL query strings.
  function toSanitizedEvent(providerId, scanResult, action, surface) {
    const findings = Array.isArray(scanResult && scanResult.findings) ? scanResult.findings : [];
    const safeFindings = findings.slice(0, 6).map((f) => ({
      id: String(f.id || "unknown").slice(0, 80),
      severity: f.severity === "BLOCK" ? "BLOCK" : f.severity === "ASK" ? "ASK" : "ALLOW",
      category: String(f.category || "unknown").slice(0, 32),
      label: String(f.label || "Sensitive content detected").slice(0, 140),
    }));
    return {
      event_id: `cai-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
      timestamp: new Date().toISOString(),
      provider_id: String(providerId || "unknown").slice(0, 32),
      surface: String(surface || "submit").slice(0, 32),
      verdict: scanResult && (scanResult.verdict === "BLOCK" || scanResult.verdict === "ASK") ? scanResult.verdict : "ALLOW",
      action: String(action || "flagged").slice(0, 32),
      rule_ids: safeFindings.map((f) => f.id),
      categories: Array.from(new Set(safeFindings.map((f) => f.category))),
      finding_count: findings.length,
      summary: safeFindings[0] ? safeFindings[0].label : "Allowed",
      local_only: true,
    };
  }

  return {
    MAX_SCAN_CHARS,
    MAX_ATTACHMENT_BYTES,
    DEFAULT_PREFS,
    RULES,
    BLOCKED_ATTACHMENT_EXTENSIONS,
    RISKY_ATTACHMENT_EXTENSIONS,
    TEXT_ATTACHMENT_EXTENSIONS,
    DOCX_EXTENSIONS,
    scanText,
    redactSecrets,
    inspectAttachment,
    extractDocxText,
    normalizeForObfuscation,
    safeUrlDecode,
    normalizePrefs,
    isAllowedLoopbackUrl,
    isStrictLoopbackEngineUrl,
    luhnCheck,
    fingerprintText,
    toSanitizedEvent,
  };
});
