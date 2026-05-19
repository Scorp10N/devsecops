<script lang="ts">
  import type { Summary } from '$lib/types';

  interface Baseline { critical: number; high: number; snapshot_date: string }

  let {
    current,
    baseline,
    onDismiss,
  }: { current: Summary; baseline: Baseline; onDismiss: () => void } = $props();

  const deltaCritical = $derived(current.critical - baseline.critical);
  const deltaHigh = $derived(current.high - baseline.high);

  function fmt(iso: string): string {
    return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }
</script>

<div style="
  display:flex;align-items:flex-start;gap:12px;
  background:rgba(255,140,0,0.07);
  border:1px solid rgba(255,140,0,0.3);
  border-left:3px solid var(--c-high);
  border-radius:3px;
  padding:12px 16px;
  margin-bottom:24px;
">
  <span style="color:var(--c-high);font-size:14px;line-height:1;margin-top:1px;">!</span>
  <div style="flex:1;">
    <div style="font-size:11px;color:var(--c-high);font-weight:600;letter-spacing:0.04em;text-transform:uppercase;margin-bottom:3px;">
      New findings since {fmt(baseline.snapshot_date)}
    </div>
    <div style="font-size:12px;color:var(--txt-2);display:flex;gap:8px;">
      {#if deltaCritical > 0}
        <span class="pill pill-critical">+{deltaCritical} critical</span>
      {/if}
      {#if deltaHigh > 0}
        <span class="pill pill-high">+{deltaHigh} high</span>
      {/if}
    </div>
  </div>
  <button
    onclick={onDismiss}
    style="font-size:10px;color:var(--txt-3);letter-spacing:0.08em;text-transform:uppercase;background:none;border:none;cursor:pointer;padding:0;margin-top:1px;transition:color 0.15s;"
    onmouseenter={(e) => (e.currentTarget as HTMLElement).style.color = 'var(--txt-2)'}
    onmouseleave={(e) => (e.currentTarget as HTMLElement).style.color = 'var(--txt-3)'}
  >dismiss</button>
</div>
