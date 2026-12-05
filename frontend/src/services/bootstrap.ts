import { LIVE_API_URL_RE, sanitizeUrl } from '../security/sanitize';
import type { BootstrapResult, HealthStatus } from '../types/api';
import type { PortalConfig } from '../types/schemas';

export const LIVE_API_OVERRIDE_KEY = 'openrsi.live_api_override';
export const FORCE_STATIC_MODE_KEY = 'openrsi.force_static_mode';

export const DEFAULT_PORTAL_CONFIG: PortalConfig = {
  schema_version: 'openrsi.config.v1',
  repo_owner: '20171806011',
  repo_name: 'openrsi',
  pages_url: 'https://20171806011.github.io/openrsi/',
  live_api_url: '',
  health_timeout_ms: 2500,
  default_mode: 'github_native',
  cors_enabled: true,
};

export function validatePortalConfig(raw: unknown): PortalConfig {
  if (!raw || typeof raw !== 'object') return DEFAULT_PORTAL_CONFIG;
  const obj = raw as Record<string, unknown>;
  const timeoutRaw = typeof obj.health_timeout_ms === 'number' ? Math.trunc(obj.health_timeout_ms) : 2500;
  const health_timeout_ms = timeoutRaw >= 100 && timeoutRaw <= 30000 ? timeoutRaw : 2500;
  const liveRaw = typeof obj.live_api_url === 'string' ? obj.live_api_url.trim() : '';
  const live_api_url = LIVE_API_URL_RE.test(liveRaw) ? liveRaw : '';
  const pagesRaw = typeof obj.pages_url === 'string' ? sanitizeUrl(obj.pages_url) : null;
  return {
    schema_version: 'openrsi.config.v1',
    repo_owner: typeof obj.repo_owner === 'string' && obj.repo_owner.trim() ? obj.repo_owner.trim() : '20171806011',
    repo_name: typeof obj.repo_name === 'string' && obj.repo_name.trim() ? obj.repo_name.trim() : 'openrsi',
    pages_url: pagesRaw ?? DEFAULT_PORTAL_CONFIG.pages_url,
    live_api_url,
    health_timeout_ms,
    default_mode: obj.default_mode === 'live' ? 'live' : 'github_native',
    cors_enabled: typeof obj.cors_enabled === 'boolean' ? obj.cors_enabled : true,
  };
}

export async function loadPortalConfig(fetchImpl: typeof fetch = fetch): Promise<PortalConfig> {
  try {
    const res = await fetchImpl('./config.json', { cache: 'no-store' });
    if (!res.ok) return DEFAULT_PORTAL_CONFIG;
    const json: unknown = await res.json();
    return validatePortalConfig(json);
  } catch {
    return DEFAULT_PORTAL_CONFIG;
  }
}

export function getLiveApiOverride(): string {
  try {
    return window.sessionStorage.getItem(LIVE_API_OVERRIDE_KEY) ?? '';
  } catch {
    return '';
  }
}

export function setLiveApiOverride(url: string): void {
  try {
    const trimmed = url.trim();
    if (!trimmed) {
      window.sessionStorage.removeItem(LIVE_API_OVERRIDE_KEY);
    } else {
      window.sessionStorage.setItem(LIVE_API_OVERRIDE_KEY, trimmed);
    }
  } catch {
    // ignore
  }
}

export function getForcedStaticMode(): boolean {
  try {
    return window.sessionStorage.getItem(FORCE_STATIC_MODE_KEY) === 'true';
  } catch {
    return false;
  }
}

export function setForcedStaticMode(force: boolean): void {
  try {
    if (force) {
      window.sessionStorage.setItem(FORCE_STATIC_MODE_KEY, 'true');
    } else {
      window.sessionStorage.removeItem(FORCE_STATIC_MODE_KEY);
    }
  } catch {
    // ignore
  }
}

export async function probeLiveHealth(
  liveApiUrl: string,
  timeoutMs = 2500,
  fetchImpl: typeof fetch = fetch
): Promise<{ health: HealthStatus | null; reason: string | null }> {
  const safeBase = sanitizeUrl(liveApiUrl);
  if (!safeBase) {
    return { health: null, reason: 'Invalid live_api_url' };
  }
  const normalizedBase = safeBase.replace(/\/+$/, '');
  const ctrl = new AbortController();
  const timer = window.setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${normalizedBase}/api/v1/health`, {
      method: 'GET',
      signal: ctrl.signal,
      credentials: 'include',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      return { health: null, reason: `HTTP ${res.status}` };
    }
    const json = (await res.json()) as Partial<HealthStatus> | null;
    if (json && json.status === 'ok' && json.mode === 'live') {
      return { health: json as HealthStatus, reason: null };
    }
    return { health: null, reason: 'Unexpected health payload' };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return { health: null, reason: `Timeout after ${timeoutMs}ms` };
    }
    return { health: null, reason: err instanceof Error ? err.message : 'Network failure' };
  } finally {
    window.clearTimeout(timer);
  }
}

export async function bootstrapDualMode(fetchImpl: typeof fetch = fetch): Promise<BootstrapResult> {
  const config = await loadPortalConfig(fetchImpl);
  const overrideUrl = getLiveApiOverride();
  const forcedStatic = getForcedStaticMode();
  const candidateUrl = (overrideUrl || config.live_api_url || '').trim();

  if (forcedStatic || !candidateUrl) {
    return {
      config,
      effectiveLiveApiUrl: candidateUrl,
      mode: 'github_native',
      health: null,
      fallbackReason: forcedStatic ? 'Static mode forced by user settings' : null,
      forcedStatic,
    };
  }

  const { health, reason } = await probeLiveHealth(candidateUrl, config.health_timeout_ms, fetchImpl);
  if (health) {
    return {
      config,
      effectiveLiveApiUrl: candidateUrl.replace(/\/+$/, ''),
      mode: 'live',
      health,
      fallbackReason: null,
      forcedStatic: false,
    };
  }

  return {
    config,
    effectiveLiveApiUrl: candidateUrl,
    mode: 'github_native',
    health: null,
    fallbackReason: reason ?? 'Health check failed',
    forcedStatic: false,
  };
}
