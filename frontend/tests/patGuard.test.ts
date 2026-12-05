import { describe, expect, it, vi } from 'vitest';
import {
  PAT_SESSION_KEY,
  clearPatSession,
  getStoredPatSession,
  validateAndStoreClassicPat,
} from '../src/security/patGuard';

describe('patGuard', () => {
  it('rejects empty/whitespace PAT with zero network calls', async () => {
    const mockFetch = vi.fn();
    const res = await validateAndStoreClassicPat('   ', mockFetch as unknown as typeof fetch);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('EMPTY_PAT');
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('rejects Fine-Grained github_pat_* locally with zero network calls', async () => {
    const mockFetch = vi.fn();
    const res = await validateAndStoreClassicPat('github_pat_11ABCDEF0123456789', mockFetch as unknown as typeof fetch);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('FINE_GRAINED_PAT_REJECTED');
    expect(mockFetch).not.toHaveBeenCalled();
    expect(window.sessionStorage.getItem(PAT_SESSION_KEY)).toBeNull();
  });

  it('rejects Classic PAT lacking public_repo or repo scope', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: 216461223, login: '20171806011' }), {
        status: 200,
        headers: { 'X-OAuth-Scopes': 'read:user' },
      })
    );
    const res = await validateAndStoreClassicPat('ghp_noscope123', mockFetch as unknown as typeof fetch);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('MISSING_PUBLIC_REPO_SCOPE');
    expect(window.sessionStorage.getItem(PAT_SESSION_KEY)).toBeNull();
  });

  it('stores valid Classic PAT exclusively in sessionStorage and clears on logout', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: 216461223, login: '20171806011' }), {
        status: 200,
        headers: { 'X-OAuth-Scopes': 'public_repo' },
      })
    );
    const res = await validateAndStoreClassicPat('ghp_validtest123', mockFetch as unknown as typeof fetch);
    expect(res.ok).toBe(true);
    expect(window.sessionStorage.getItem(PAT_SESSION_KEY)).toContain('ghp_validtest123');
    expect(JSON.stringify(window.localStorage)).not.toContain('ghp_validtest123');
    expect(document.cookie).not.toContain('ghp_validtest123');
    expect(getStoredPatSession()?.github_id).toBe(216461223);

    clearPatSession();
    expect(getStoredPatSession()).toBeNull();
    expect(window.sessionStorage.getItem(PAT_SESSION_KEY)).toBeNull();
  });
});
