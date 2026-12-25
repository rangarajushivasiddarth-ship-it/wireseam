const SENSITIVE_HEADERS_EXACT = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-signature",
  "x-hub-signature",
  "x-hub-signature-256",
  "stripe-signature",
  "svix-signature",
  "webhook-signature",
  "x-webhook-secret",
  "x-supabase-auth",
]);

const SENSITIVE_HEADER_SUBSTRINGS = [
  "secret",
  "token",
  "password",
  "apikey",
  "api-key",
  "auth",
  "cookie",
  "signature",
  "credential",
  "private-key",
];

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "secret",
  "client_secret",
  "api_key",
  "apikey",
  "key",
  "sig",
  "signature",
  "auth",
  "password",
  "passwd",
  "code",
]);

const BEARER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const KNOWN_KEY_RE =
  /\b(?:sk_live_|sk_test_|pk_live_|whsec_|ghp_|gho_|github_pat_|sbp_|sb_secret_|AKIA|AIza)[A-Za-z0-9_-]{12,}\b/g;
const QUOTED_SECRET_RE =
  /("?(?:password|passwd|secret|api_?key|access_?token|refresh_?token|id_?token|client_?secret|private_?key|webhook_?secret)"?\s*[:=]\s*)(["'])([^"']*)\2/gi;
const UNQUOTED_SECRET_RE =
  /(\b(?:password|passwd|secret|api_?key|access_?token|refresh_?token|id_?token|client_?secret|private_?key|webhook_?secret)\s*[:=]\s*)([^"',}\s&]+)/gi;

export function isSensitiveHeaderName(name: string): boolean {
  const lower = name.toLowerCase();
  if (SENSITIVE_HEADERS_EXACT.has(lower)) return true;
  return SENSITIVE_HEADER_SUBSTRINGS.some((needle) => lower.includes(needle));
}

export function redactText(input: string, extraSecrets: string[] = []): string {
  let out = input;

  for (const secret of extraSecrets) {
    if (secret.length >= 4) {
      out = out.split(secret).join("[REDACTED]");
    }
  }

  out = out.replace(BEARER_RE, "$1 [REDACTED]");
  out = out.replace(JWT_RE, "[REDACTED_JWT]");
  out = out.replace(KNOWN_KEY_RE, "[REDACTED_KEY]");
  out = out.replace(QUOTED_SECRET_RE, "$1$2[REDACTED]$2");
  out = out.replace(UNQUOTED_SECRET_RE, "$1[REDACTED]");
  return out;
}

export function redactHeaders(
  headers: Record<string, string>,
  extraSecrets: string[] = []
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    out[key] = isSensitiveHeaderName(key) ? "[REDACTED]" : redactText(value, extraSecrets);
  }
  return out;
}

export function redactUrl(rawUrl: string, extraSecrets: string[] = []): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return redactText(rawUrl, extraSecrets);
  }

  if (parsed.username || parsed.password) {
    parsed.username = parsed.username ? "[REDACTED]" : "";
    parsed.password = parsed.password ? "[REDACTED]" : "";
  }

  const parts: string[] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
      parts.push(`${encodeURIComponent(key)}=[REDACTED]`);
    } else {
      parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(redactText(value, extraSecrets))}`);
    }
  }

  const query = parts.length > 0 ? `?${parts.join("&")}` : "";
  const auth =
    parsed.username || parsed.password
      ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ""}@`
      : "";
  return `${parsed.protocol}//${auth}${parsed.host}${parsed.pathname}${query}${parsed.hash}`;
}

export function truncateAndRedactBody(
  body: string,
  maxLen = 512,
  extraSecrets: string[] = []
): string {
  const clean = redactText(body, extraSecrets);
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen)}… [truncated]`;
}
