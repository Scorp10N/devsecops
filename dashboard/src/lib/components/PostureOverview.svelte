<script lang="ts">
  import type { PostureSnapshot } from '$lib/types';

  let {
    posture,
    history,
  }: {
    posture: PostureSnapshot;
    history: PostureSnapshot[];
  } = $props();

  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const COLORS: Record<string, string> = {
    critical: 'bg-red-100 text-red-800 border-red-200',
    high: 'bg-orange-100 text-orange-800 border-orange-200',
    medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
    low: 'bg-blue-100 text-blue-800 border-blue-200',
    info: 'bg-gray-100 text-gray-600 border-gray-200',
  };

  const globalSparkline = $derived.by(() => {
    if (history.length < 2) return '';
    const points = history.map((s) => s.total.critical * 10 + s.total.high * 3 + s.total.medium);
    return toPath(points, 200, 40);
  });

  function repoScore(s: PostureSnapshot, repo: string): number {
    const r = s.by_repo[repo];
    if (!r) return 0;
    return r.critical * 10 + r.high * 3 + r.medium;
  }

  function repoSparkline(repo: string): { path: string; color: string } | null {
    if (history.length < 2) return null;
    const points = history.map((s) => repoScore(s, repo));
    const latestScore = repoScore(posture, repo);
    return {
      path: toPath(points, 80, 24),
      color: latestScore > 0 ? '#dc2626' : '#16a34a',
    };
  }

  function toPath(points: number[], w: number, h: number): string {
    const max = Math.max(...points, 1);
    const coords = points.map((v, i) => {
      const x = (i / (points.length - 1)) * w;
      const y = h - (v / max) * h;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    return `M ${coords.join(' L ')}`;
  }

  function ago(iso: string): string {
    const diff = Date.now() - new Date(iso).getTime();
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  }

  const repos = $derived(Object.keys(posture.by_repo));
</script>

<div class="space-y-6">
  <!-- Global severity totals -->
  <div class="grid grid-cols-5 gap-3">
    {#each SEVERITIES as sev}
      <div class="border rounded-lg p-4 text-center {COLORS[sev]}">
        <div class="text-2xl font-bold">{posture.total[sev] ?? 0}</div>
        <div class="text-xs mt-1 capitalize">{sev}</div>
      </div>
    {/each}
  </div>

  <!-- Global trend sparkline -->
  {#if history.length >= 2}
    <div class="border rounded-lg p-4">
      <p class="text-xs text-gray-500 mb-2">Weighted findings — last {history.length} scans</p>
      <svg viewBox="0 0 200 40" class="w-full h-10">
        <path d={globalSparkline} fill="none" stroke="#3b82f6" stroke-width="1.5" />
      </svg>
    </div>
  {/if}

  <!-- Per-repo rows with inline sparklines -->
  <div class="space-y-1">
    {#each repos as repo}
      {@const summary = posture.by_repo[repo]}
      {@const spark = repoSparkline(repo)}
      <div class="flex items-center gap-4 py-2 border-b border-gray-100 last:border-0">
        <!-- Repo name -->
        <span class="font-medium text-sm w-40 flex-shrink-0">{repo}</span>

        <!-- Severity pills -->
        <div class="flex gap-1 flex-1">
          {#if summary.critical > 0}
            <span class="text-xs px-1.5 py-0.5 rounded bg-red-100 text-red-700 border border-red-200">
              {summary.critical}c
            </span>
          {/if}
          {#if summary.high > 0}
            <span class="text-xs px-1.5 py-0.5 rounded bg-orange-100 text-orange-700 border border-orange-200">
              {summary.high}h
            </span>
          {/if}
          {#if summary.critical === 0 && summary.high === 0}
            <span class="text-xs text-green-600">✓ clean</span>
          {/if}
        </div>

        <!-- Per-repo sparkline (80×24) -->
        {#if spark}
          <svg width="80" height="24" class="flex-shrink-0 opacity-80">
            <path d={spark.path} fill="none" stroke={spark.color} stroke-width="1.5" />
          </svg>
        {:else}
          <div class="w-20 flex-shrink-0"></div>
        {/if}
      </div>
    {/each}
  </div>

  <!-- Last scanned timestamps -->
  <div class="text-sm text-gray-500 space-y-1">
    {#each Object.entries(posture.last_scanned) as [repo, ts]}
      <div>
        <span class="font-medium text-gray-700">{repo.split('/')[1]}</span>
        — last scanned {ago(ts)}
      </div>
    {/each}
  </div>
</div>
