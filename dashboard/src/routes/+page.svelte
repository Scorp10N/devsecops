<script lang="ts">
  import '../app.css';
  import type { PageData } from './$types';
  import PostureOverview from '$lib/components/PostureOverview.svelte';
  import ToolDrilldown from '$lib/components/ToolDrilldown.svelte';
  import AlertBanner from '$lib/components/AlertBanner.svelte';
  import type { Summary } from '$lib/types';

  interface Baseline { critical: number; high: number; snapshot_date: string }
  const BASELINE_KEY = 'security-dashboard:baseline';

  let { data }: { data: PageData } = $props();

  let baseline = $state<Baseline | null>(null);
  let showBanner = $state(false);

  $effect(() => {
    if (!data.posture) return;
    const raw = localStorage.getItem(BASELINE_KEY);
    if (!raw) {
      localStorage.setItem(BASELINE_KEY, JSON.stringify({
        critical: data.posture.total.critical,
        high: data.posture.total.high,
        snapshot_date: data.posture.generated_at,
      }));
      return;
    }
    const b: Baseline = JSON.parse(raw);
    baseline = b;
    showBanner =
      data.posture.total.critical > b.critical ||
      data.posture.total.high > b.high;
  });

  function dismiss() {
    if (!data.posture) return;
    const next: Baseline = {
      critical: data.posture.total.critical,
      high: data.posture.total.high,
      snapshot_date: data.posture.generated_at,
    };
    localStorage.setItem(BASELINE_KEY, JSON.stringify(next));
    baseline = next;
    showBanner = false;
  }
</script>

<svelte:head>
  <title>Security Dashboard — Scorp10N</title>
</svelte:head>

<div class="max-w-4xl mx-auto px-6 py-10">
  <div class="flex justify-between items-center mb-8">
    <div>
      <h1 class="text-2xl font-bold">Security Posture</h1>
      <p class="text-sm text-gray-400">Scorp10N</p>
    </div>
  </div>

  {#if showBanner && baseline && data.posture}
    <AlertBanner
      current={data.posture.total}
      {baseline}
      onDismiss={dismiss}
    />
  {/if}

  {#if data.postureError}
    <div class="bg-red-50 border border-red-200 rounded p-4 mb-6 text-sm text-red-700">
      {data.postureError}
    </div>
  {/if}

  {#if data.posture}
    <section class="mb-10">
      <PostureOverview posture={data.posture} history={data.history} />
    </section>

    <section>
      <h2 class="text-lg font-semibold mb-4">Findings by tool</h2>
      <ToolDrilldown findings={data.findings} repos={Object.keys(data.posture.by_repo)} />
    </section>
  {/if}
</div>
