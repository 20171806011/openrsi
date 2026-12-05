import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_PORTAL_CONFIG, bootstrapDualMode, loadPortalConfig, probeLiveHealth } from '../src/services/bootstrap';
import { loadStaticLedgerPartialTolerant } from '../src/services/githubStaticProvider';

describe('bootstrapDualMode & partial tolerance', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('falls back to safe defaults when config.json returns 404', async () => {
    const mockFetch = vi.fn().mockResolvedValue(new Response('Not found', { status: 404 }));
    const cfg = await loadPortalConfig(mockFetch as unknown as typeof fetch);
    expect(cfg).toEqual(DEFAULT_PORTAL_CONFIG);
  });

  it('falls back to github_native on 503 or malformed JSON health response', async () => {
    const mock503 = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('config.json')) {
        return new Response(
          JSON.stringify({ ...DEFAULT_PORTAL_CONFIG, live_api_url: 'http://127.0.0.1:8000' }),
          { status: 200 }
        );
      }
      return new Response('Unavailable', { status: 503 });
    });
    const res503 = await bootstrapDualMode(mock503 as unknown as typeof fetch);
    expect(res503.mode).toBe('github_native');

    const mockBadJson = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('config.json')) {
        return new Response(
          JSON.stringify({ ...DEFAULT_PORTAL_CONFIG, live_api_url: 'http://127.0.0.1:8000' }),
          { status: 200 }
        );
      }
      return new Response('{bad json', { status: 200 });
    });
    const resBad = await bootstrapDualMode(mockBadJson as unknown as typeof fetch);
    expect(resBad.mode).toBe('github_native');
  });

  it('aborts health probe after 2500ms timeout and activates fallback', async () => {
    vi.useFakeTimers();
    const slowFetch = vi.fn((_url: RequestInfo | URL, init?: RequestInit) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });
    });

    const promise = probeLiveHealth('http://127.0.0.1:8000', 2500, slowFetch as unknown as typeof fetch);
    await vi.advanceTimersByTimeAsync(2550);
    const res = await promise;
    expect(res.health).toBeNull();
    expect(res.reason).toContain('2500ms');
  });

  it('activates live mode on HTTP 200 health payload', async () => {
    const mockOk = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('config.json')) {
        return new Response(
          JSON.stringify({ ...DEFAULT_PORTAL_CONFIG, live_api_url: 'http://127.0.0.1:8000' }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          status: 'ok',
          mode: 'live',
          version: '0.1.0',
          sandbox_tier: 'subprocess_watchdog',
          auth_tiers: ['A1', 'A2', 'A3', 'A4'],
          ledger_hash: 'abc',
          timestamp: '2026-12-03T16:00:00Z',
        }),
        { status: 200 }
      );
    });
    const res = await bootstrapDualMode(mockOk as unknown as typeof fetch);
    expect(res.mode).toBe('live');
    expect(res.health?.status).toBe('ok');
  });

  it('degrades gracefully when one ./data/*.json slice returns 404 or 500', async () => {
    const mockPartial = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('graveyard.json')) {
        return new Response('Missing', { status: 404 });
      }
      if (url.includes('status.json')) {
        return new Response(
          JSON.stringify({
            schema_version: 'openrsi.status.v1',
            updated_at: '2026-12-03T16:00:00Z',
            ledger_commit: 'abc',
            platform_mode: 'github_native',
            counts: {
              bottlenecks: 6,
              tasks_total: 10,
              tasks_open: 10,
              active_leases: 0,
              verified_artifacts: 1,
              graveyard_entries: 1,
              critiques: 0,
            },
            verifier_versions: { kernel: 'v1', sandbox_image: 'py312', lean_toolchain: 'v4.36.0' },
          }),
          { status: 200 }
        );
      }
      return new Response('Server error', { status: 500 });
    });

    const result = await loadStaticLedgerPartialTolerant(mockPartial as unknown as typeof fetch);
    expect(result.sliceStatuses.status.ok).toBe(true);
    expect(result.snapshot.status?.counts.tasks_total).toBe(10);
    expect(result.sliceStatuses.graveyard.ok).toBe(false);
  });
});
