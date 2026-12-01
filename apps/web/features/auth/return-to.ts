import { sanitizeNextUrl } from "@multica/core/auth";

export function safeReturnTo(value: string | null): string | null {
  if (!value || new TextEncoder().encode(value).length > 2048) return null;
  const next = sanitizeNextUrl(value);
  if (!next) return null;
  const url = new URL(next, "https://multica.invalid");
  return url.pathname.startsWith("//") ? null : next;
}

export function currentReturnTo(): string | null {
  const { pathname, search, hash } = window.location;
  return safeReturnTo(pathname + search + hash);
}

export function withReturnTo(path: string, next: string | null): string {
  return next ? `${path}?next=${encodeURIComponent(next)}` : path;
}
