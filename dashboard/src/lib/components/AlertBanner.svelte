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

<div class="flex items-start gap-4 bg-amber-50 border border-amber-300 rounded-lg p-4 mb-6">
  <span class="text-amber-500 text-lg leading-none">⚠</span>
  <div class="flex-1 text-sm">
    <p class="font-medium text-amber-800">New findings since {fmt(baseline.snapshot_date)}</p>
    <p class="text-amber-700 mt-1">
      {#if deltaCritical > 0}<span class="font-semibold">+{deltaCritical} critical</span>{/if}
      {#if deltaCritical > 0 && deltaHigh > 0}&nbsp; {/if}
      {#if deltaHigh > 0}<span class="font-semibold">+{deltaHigh} high</span>{/if}
    </p>
  </div>
  <button
    onclick={onDismiss}
    class="text-xs text-amber-600 hover:text-amber-800 underline flex-shrink-0"
  >
    Dismiss
  </button>
</div>
