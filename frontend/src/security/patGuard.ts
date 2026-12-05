export const PAT_SESSION_KEY = 'openrsi.gh_classic_pat';

export interface StoredPatSession {
  token: string;
  github_id: number;
  github_login: string;
  scopes: string[];
  verified_at: string;
}

export type PatValidationErrorCode =
  | 'EMPTY_PAT'
  | 'FINE_GRAINED_PAT_REJECTED'
  | 'GITHUB_AUTH_FAILED'
  | 'MISSING_PUBLIC_REPO_SCOPE'
  | 'NETWORK_ERROR';

export type PatValidationResult =
  | { ok: true; session: StoredPatSession }
  | { ok: false; code: PatValidationErrorCode; message: string; messageZh: string };

export function checkPatInputPreNetwork(rawInput: string): PatValidationResult | null {
  const token = rawInput.trim();
  if (!token) {
    return {
      ok: false,
      code: 'EMPTY_PAT',
      message: 'Token cannot be empty.',
      messageZh: '令牌不能为空。',
    };
  }
  if (/^github_pat_/i.test(token)) {
    return {
      ok: false,
      code: 'FINE_GRAINED_PAT_REJECTED',
      message:
        'Fine-Grained PATs (github_pat_*) are rejected in browser mode. Use a Classic PAT (ghp_*) with public_repo scope or use Zero-PAT 1-Click Issue Deep-Links.',
      messageZh:
        '浏览器模式拒绝 Fine-Grained PAT (github_pat_*)。请使用具备 public_repo 权限的 Classic PAT (ghp_*)，或直接使用免令牌的一键 Issue 深度链接。',
    };
  }
  return null;
}

export function getStoredPatSession(): StoredPatSession | null {
  try {
    const raw = window.sessionStorage.getItem(PAT_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredPatSession>;
    if (
      typeof parsed.token === 'string' &&
      parsed.token.length > 0 &&
      !/^github_pat_/i.test(parsed.token) &&
      typeof parsed.github_id === 'number' &&
      typeof parsed.github_login === 'string'
    ) {
      return {
        token: parsed.token,
        github_id: parsed.github_id,
        github_login: parsed.github_login,
        scopes: Array.isArray(parsed.scopes) ? parsed.scopes : [],
        verified_at: typeof parsed.verified_at === 'string' ? parsed.verified_at : new Date().toISOString(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function savePatSession(session: StoredPatSession): void {
  window.sessionStorage.setItem(PAT_SESSION_KEY, JSON.stringify(session));
}

export function clearPatSession(): void {
  try {
    window.sessionStorage.removeItem(PAT_SESSION_KEY);
  } catch {
    // ignore
  }
}

export async function validateAndStoreClassicPat(
  rawInput: string,
  fetchImpl: typeof fetch = fetch
): Promise<PatValidationResult> {
  const preCheck = checkPatInputPreNetwork(rawInput);
  if (preCheck) {
    return preCheck;
  }
  const token = rawInput.trim();
  try {
    const res = await fetchImpl('https://api.github.com/user', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
      },
    });
    if (!res.ok) {
      return {
        ok: false,
        code: 'GITHUB_AUTH_FAILED',
        message: `GitHub rejected the token (HTTP ${res.status}).`,
        messageZh: `GitHub 令牌校验失败 (HTTP ${res.status})。`,
      };
    }
    const scopesHeader = res.headers.get('X-OAuth-Scopes') ?? '';
    const scopes = scopesHeader
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (!scopes.includes('public_repo') && !scopes.includes('repo')) {
      return {
        ok: false,
        code: 'MISSING_PUBLIC_REPO_SCOPE',
        message: `Classic PAT requires 'public_repo' or 'repo' OAuth scope (found: ${scopes.join(', ') || 'none'}).`,
        messageZh: `Classic PAT 必须具备 public_repo 或 repo 权限作用域（当前仅检测到：${scopes.join(', ') || '无'}）。`,
      };
    }
    const userJson = (await res.json()) as { id?: number; login?: string };
    if (typeof userJson.id !== 'number' || typeof userJson.login !== 'string') {
      return {
        ok: false,
        code: 'GITHUB_AUTH_FAILED',
        message: 'GitHub /user response missing numeric id or login.',
        messageZh: 'GitHub /user 响应缺少数字 ID 或用户名。',
      };
    }
    const session: StoredPatSession = {
      token,
      github_id: userJson.id,
      github_login: userJson.login,
      scopes,
      verified_at: new Date().toISOString(),
    };
    savePatSession(session);
    return { ok: true, session };
  } catch (err) {
    return {
      ok: false,
      code: 'NETWORK_ERROR',
      message: err instanceof Error ? err.message : 'Failed to verify token with api.github.com.',
      messageZh: '请求 api.github.com 验证令牌时发生网络错误。',
    };
  }
}
