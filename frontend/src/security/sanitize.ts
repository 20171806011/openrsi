const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;
const STRIP_CTRL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const UNTRUSTED_FULL_RE = /<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^>\n<]*)?>>>/gi;
const UNTRUSTED_PREFIX_RE = /<<<\s*(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s"'<>]*)?/gi;
const HTML_TAG_RE = /<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*>/g;
const UNCLOSED_HTML_TAG_RE = /<[A-Za-z/!?](?:[^<>'"]|"[^"]*"|'[^']*')*(?=<|$)/g;
const UNCLOSED_QUOTE_TAG_RE = /<[A-Za-z/!?][^>]*(?:>|$)/g;
const TRIPLE_ANGLE_RE = /<{3,}/g;
const ANGLE_BRACKET_RE = /[<>]/g;
const UNTRUSTED_FALLBACK_RE = /(?:END\s*_\s*)?UNTRUSTED\s*_\s*DATA(?:\s*_[^\s"'<>]*)?(?:\s*>>>)?/gi;

export const TASK_ID_RE = /^[a-z0-9-]{1,64}$/;
export const DECOMPOSE_SLUG_RE = /^[a-z0-9-]{3,64}$/;
export const SUBMISSION_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const ARTIFACT_ADDR_RE = /^\[\[rsi:[a-z0-9-]+:[0-9]{4,}\]\]$/;
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
export const LIVE_API_URL_RE = /^(|https?:\/\/.+)$/;

export function sanitizeUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const cleaned = raw.replace(CONTROL_CHARS_RE, '').trim();
  if (!cleaned) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function stripUntrustedDelimiters(input: string): string {
  let cleaned = (input ?? '').replace(STRIP_CTRL_CHARS_RE, '');
  let converged = false;
  let updated = cleaned;
  for (let i = 0; i < 64; i += 1) {
    updated = cleaned.replace(UNTRUSTED_FULL_RE, '[STRIPPED_MARKER]');
    updated = updated.replace(UNTRUSTED_PREFIX_RE, '[STRIPPED_MARKER]');
    updated = updated.replace(HTML_TAG_RE, '');
    updated = updated.replace(UNCLOSED_HTML_TAG_RE, '');
    if (updated === cleaned) {
      converged = true;
      break;
    }
    cleaned = updated;
  }
  if (!converged) {
    cleaned = updated.replace(ANGLE_BRACKET_RE, '');
  }
  let postConverged = false;
  let postUpdated = cleaned;
  for (let i = 0; i < 64; i += 1) {
    postUpdated = cleaned.replace(UNCLOSED_QUOTE_TAG_RE, '');
    postUpdated = postUpdated.replace(UNTRUSTED_FULL_RE, '[STRIPPED_MARKER]');
    postUpdated = postUpdated.replace(UNTRUSTED_PREFIX_RE, '[STRIPPED_MARKER]');
    if (postUpdated === cleaned) {
      postConverged = true;
      break;
    }
    cleaned = postUpdated;
  }
  if (!postConverged) {
    cleaned = postUpdated.replace(ANGLE_BRACKET_RE, '');
  }
  let cleanupConverged = false;
  let cleanupUpdated = cleaned;
  for (let i = 0; i < 64; i += 1) {
    cleanupUpdated = cleaned.replace(TRIPLE_ANGLE_RE, '');
    cleanupUpdated = cleanupUpdated.replace(UNTRUSTED_FULL_RE, '[STRIPPED_MARKER]');
    cleanupUpdated = cleanupUpdated.replace(UNTRUSTED_PREFIX_RE, '[STRIPPED_MARKER]');
    cleanupUpdated = cleanupUpdated.replace(UNTRUSTED_FALLBACK_RE, '[STRIPPED_MARKER]');
    cleanupUpdated = cleanupUpdated.replace(HTML_TAG_RE, '');
    cleanupUpdated = cleanupUpdated.replace(UNCLOSED_HTML_TAG_RE, '');
    cleanupUpdated = cleanupUpdated.replace(UNCLOSED_QUOTE_TAG_RE, '');
    if (cleanupUpdated === cleaned) {
      cleanupConverged = true;
      break;
    }
    cleaned = cleanupUpdated;
  }
  if (!cleanupConverged) {
    cleaned = cleanupUpdated
      .replace(ANGLE_BRACKET_RE, '')
      .replace(UNTRUSTED_FALLBACK_RE, '[STRIPPED_MARKER]');
  }
  return cleaned;
}

export function generateHexNonce(byteLen = 8): string {
  const bytes = new Uint8Array(byteLen);
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function isValidTaskSlug(slug: string): boolean {
  return DECOMPOSE_SLUG_RE.test(slug.trim());
}

export function isValidTaskId(taskId: string): boolean {
  return TASK_ID_RE.test(taskId.trim());
}

export function isValidArtifactAddr(addr: string): boolean {
  return ARTIFACT_ADDR_RE.test(addr.trim());
}

export function isValidSubmissionId(id: string): boolean {
  return SUBMISSION_ID_RE.test(id.trim());
}

export function isFiniteNumber(val: unknown): val is number {
  return typeof val === 'number' && Number.isFinite(val);
}

export function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function sanitizeCsvCell(value: unknown): string {
  let raw = value === null || value === undefined ? '' : String(value);
  raw = stripUntrustedDelimiters(raw);
  if (/^[=+\-@\t\r\n]/.test(raw)) {
    raw = `'${raw}`;
  }
  if (/[",\r\n]/.test(raw)) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
}

export async function sha256Hex(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }
  return '0'.repeat(64);
}
