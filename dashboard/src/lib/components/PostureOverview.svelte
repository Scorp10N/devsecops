<script lang="ts">
  import type { PostureSnapshot } from '$lib/types';

  let {
    posture,
    history,
  }: {
    posture: PostureSnapshot;
    history: PostureSnapshot[];
  } = $props();

  const SEVS = ['critical', 'high', 'medium', 'low', 'info'] as const;

  const SEV_LABEL: Record<string, string> = {
    critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO',
  };

  function glowClass(sev: string, count: number): string {
    if (count === 0) return 'glow-zero';
    return `glow-${sev}`;
  }

  /* ── Sparkline ───────────────────────────────────────────── */
  function toPath(points: number[], w: number, h: number, pad = 2): string {
    if (points.length < 2) return '';
    const max = Math.max(...points, 1);
    const coords = points.map((v, i) => {
      const x = pad + (i / (points.length - 1)) * (w - pad * 2);
      const y = (h - pad) - (v / max) * (h - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    return `M ${coords.join(' L ')}`;
  }

  function score(s: PostureSnapshot): number {
    return s.total.critical * 10 + s.total.high * 3 + s.total.medium;
  }

  function repoScore(s: PostureSnapshot, repo: string): number {
    const r = s.by_repo[repo];
    if (!r) return 0;
    return r.critical * 10 + r.high * 3 + r.medium;
  }

  const globalPath = $derived.by(() => {
    if (history.length < 2) return '';
    return toPath(history.map(score), 220, 44);
  });

  function repoSpark(repo: string): { path: string; color: string; area: string } | null {
    if (history.length < 2) return null;
    const pts = history.map((s) => repoScore(s, repo));
    const latest = repoScore(posture, repo);
    const color = latest > 0 ? '#ff3f3f' : '#00cc77';
    const areaColor = latest > 0 ? 'rgba(255,63,63,0.08)' : 'rgba(0,204,119,0.08)';
    const path = toPath(pts, 88, 26);
    // area fill path
    const pts2 = history.map((s, i) => {
      const x = 2 + (i / (history.length - 1)) * 84;
      const max = Math.max(...pts, 1);
      const y = 24 - (repoScore(s, repo) / max) * 22;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const first = pts2[0].split(',');
    const last = pts2[pts2.length - 1].split(',');
    const area = `M ${pts2.join(' L ')} L ${last[0]},26 L ${first[0]},26 Z`;
    return { path, color, area: areaColor + '|' + area };
  }

  /* ── Trend ───────────────────────────────────────────────── */
  function trend(): { dir: 'up' | 'down' | 'flat'; label: string; color: string } {
    if (history.length < 2) return { dir: 'flat', label: '—', color: 'var(--txt-3)' };
    const prev = score(history[history.length - 2]);
    const curr = score(history[history.length - 1]);
    if (curr > prev) return { dir: 'up', label: '↑', color: 'var(--c-critical)' };
    if (curr < prev) return { dir: 'down', label: '↓', color: 'var(--c-clean)' };
    return { dir: 'flat', label: '→', color: 'var(--txt-3)' };
  }

  const t = $derived(trend());

  /* ── Ago ─────────────────────────────────────────────────── */
  function ago(iso: string): string {
    const diff = Date.now() - new Date(iso).getTime();
    const m = Math.floor(diff / 60000);
    if (m < 60) return `${m}m`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h}h`;
    return `${Math.floor(h / 24)}d`;
  }

  const repos = $derived(Object.keys(posture.by_repo));
</script>

<div style="display:flex;flex-direction:column;gap:20px;">

  <!-- Severity totals -->
  <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:8px;">
    {#each SEVS as sev}
      {@const count = posture.total[sev] ?? 0}
      <div class="card" style="padding:14px 12px;text-align:center;">
        <div class="font-display {glowClass(sev, count)}"
          style="font-size:28px;font-weight:700;line-height:1;margin-bottom:4px;">
          {count}
        </div>
        <div style="font-size:9px;letter-spacing:0.14em;color:var(--txt-3);">{SEV_LABEL[sev]}</div>
      </div>
    {/each}
  </div>

  <!-- Global trend + sparkline -->
  {#if history.length >= 2}
    <div class="card" style="padding:14px 16px;">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
        <div class="label">weighted trend — {history.length} scans</div>
        <span style="font-size:16px;color:{t.color};font-weight:600;">{t.label}</span>
      </div>
      <svg viewBox="0 0 220 44" style="width:100%;height:44px;overflow:visible;">
        <defs>
          <linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--c-acc)" stop-opacity="0.12"/>
            <stop offset="100%" stop-color="var(--c-acc)" stop-opacity="0"/>
          </linearGradient>
        </defs>
        <!-- area -->
        {#if globalPath}
          {@const pts = history.map((s, i) => {
            const pts_ = history.map(score);
            const max = Math.max(...pts_, 1);
            const x = 2 + (i / (history.length - 1)) * 216;
            const y = 42 - (score(s) / max) * 38;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })}
          <path
            d={`M ${pts.join(' L ')} L ${(2 + 216).toFixed(1)},44 L 2,44 Z`}
            fill="url(#sparkGrad)"
          />
        {/if}
        <path d={globalPath} fill="none" stroke="var(--c-acc)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
        <!-- last point dot -->
        {#if globalPath}
          {@const lastScore = score(history[history.length - 1])}
          {@const maxScore = Math.max(...history.map(score), 1)}
          {@const lx = 218}
          {@const ly = 42 - (lastScore / maxScore) * 38}
          <circle cx={lx} cy={ly} r="2.5" fill="var(--c-acc)" opacity="0.8"/>
        {/if}
      </svg>
    </div>
  {/if}

  <!-- Per-repo rows -->
  <div class="card" style="overflow:hidden;">
    <div style="padding:12px 16px 8px;border-bottom:1px solid var(--border);">
      <div class="label">repositories</div>
    </div>
    {#each repos as repo, i}
      {@const summary = posture.by_repo[repo]}
      {@const spark = repoSpark(repo)}
      {@const scanned = posture.last_scanned[repo]}
      {@const isClean = summary.critical === 0 && summary.high === 0}
      <div class="repo-row {!isClean ? 'repo-row--dirty' : ''}"
        style="border-bottom:{i < repos.length - 1 ? '1px solid var(--border)' : 'none'};"
      >
        <!-- repo name -->
        <div style="width:0;flex:1;min-width:0;">
          <div style="font-size:12px;font-weight:500;color:var(--txt);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
            {repo.split('/')[1] ?? repo}
          </div>
          {#if scanned}
            <div style="font-size:10px;color:var(--txt-3);margin-top:1px;">{ago(scanned)} ago</div>
          {/if}
        </div>

        <!-- severity pills -->
        <div style="display:flex;gap:4px;align-items:center;flex-shrink:0;">
          {#if summary.critical > 0}
            <span class="pill pill-critical">{summary.critical}c</span>
          {/if}
          {#if summary.high > 0}
            <span class="pill pill-high">{summary.high}h</span>
          {/if}
          {#if summary.medium > 0}
            <span class="pill pill-medium">{summary.medium}m</span>
          {/if}
          {#if isClean}
            <span class="pill pill-clean">✓ clean</span>
          {/if}
        </div>

        <!-- sparkline -->
        {#if spark}
          {@const [areaColor, areaPath] = spark.area.split('|')}
          <svg width="88" height="26" style="flex-shrink:0;">
            <path d={areaPath} fill={areaColor}/>
            <path d={spark.path} fill="none" stroke={spark.color} stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity="0.85"/>
          </svg>
        {:else}
          <div style="width:88px;flex-shrink:0;"></div>
        {/if}
      </div>
    {/each}
  </div>

</div>
