import type { PageServerLoad } from './$types';
import { getInstallationToken } from '$lib/server/github-app';
import { error } from '@sveltejs/kit';
import type { NormalizedFindings, PostureSnapshot } from '$lib/types';

const OWNER = 'Scorp10N';
const REPO = 'security-data';
const BASE = `https://api.github.com/repos/${OWNER}/${REPO}/contents`;

async function ghFetch<T>(path: string, token: string, raw = true): Promise<T> {
  const res = await fetch(`${BASE}/${path}`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: raw
        ? 'application/vnd.github.raw+json'
        : 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    },
  });
  if (!res.ok) throw new Error(`GitHub API ${path}: ${res.status}`);
  return res.json() as Promise<T>;
}

export const load: PageServerLoad = async () => {
  let token: string;
  try {
    token = await getInstallationToken();
  } catch (e) {
    throw error(502, `Could not authenticate with GitHub App: ${e instanceof Error ? e.message : e}`);
  }

  // Fetch posture and history in parallel; findings depend on posture keys
  const [postureResult, historyResult] = await Promise.allSettled([
    ghFetch<PostureSnapshot>('posture/snapshot-latest.json', token),
    (async () => {
      const entries = await ghFetch<Array<{ name: string }>>('posture', token, false);
      const names = entries
        .map((e) => e.name)
        .filter((n) => n.startsWith('snapshot-') && n.endsWith('.json') && n !== 'snapshot-latest.json')
        .sort()
        .slice(-30);
      const snapshots = await Promise.all(names.map((n) => ghFetch<PostureSnapshot>(`posture/${n}`, token)));
      // Filter out snapshots from before the schema change (old schema used total_active/by_severity)
      return snapshots.filter((s) => s && typeof (s as unknown as Record<string, unknown>).total === 'object');
    })(),
  ]);

  const posture = postureResult.status === 'fulfilled' ? postureResult.value : null;
  const history = historyResult.status === 'fulfilled' ? historyResult.value : [];
  const postureError = postureResult.status === 'rejected' ? String(postureResult.reason) : null;

  // Fetch per-repo findings derived from posture keys
  const repoSlugs = posture ? Object.keys(posture.by_repo) : [];
  const findingsEntries = await Promise.allSettled(
    repoSlugs.map(async (slug) => {
      const data = await ghFetch<NormalizedFindings>(`findings/${slug}/latest/normalized.json`, token);
      return [slug, data] as const;
    })
  );
  const findings: Record<string, NormalizedFindings> = {};
  for (const r of findingsEntries) {
    if (r.status === 'fulfilled') {
      const [slug, data] = r.value;
      findings[slug] = data;
    }
  }

  return { posture, history, findings, postureError };
};
