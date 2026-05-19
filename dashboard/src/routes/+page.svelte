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

  function fmtTs(iso: string): string {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
  }
</script>

<svelte:head>
  <title>Security Dashboard — Scorp10N</title>
</svelte:head>

<div class="max-w-4xl mx-auto px-6 py-10">

  <!-- Header -->
  <header class="mb-10 anim">
    <div class="flex items-start justify-between gap-4">
      <div>
        <div class="label mb-2">security posture</div>
        <h1 class="font-display text-3xl font-700 tracking-tight" style="color:var(--txt);letter-spacing:-0.02em;">
          Scorp10N
        </h1>
      </div>
      <div class="flex flex-col items-end gap-1 pt-1">
        <div class="flex items-center gap-2">
          <div class="status-live"></div>
          <span style="font-size:10px;color:var(--txt-2);letter-spacing:0.1em;">LIVE</span>
        </div>
        {#if data.posture}
          <span style="font-size:10px;color:var(--txt-3);">
            {fmtTs(data.posture.generated_at)}
          </span>
        {/if}
      </div>
    </div>
    <div style="height:1px;background:linear-gradient(90deg,var(--border-acc),transparent);margin-top:16px;"></div>
  </header>

  <!-- Alert banner -->
  {#if showBanner && baseline && data.posture}
    <div class="anim anim-1">
      <AlertBanner
        current={data.posture.total}
        {baseline}
        onDismiss={dismiss}
      />
    </div>
  {/if}

  <!-- Fetch error -->
  {#if data.postureError}
    <div class="card anim anim-1" style="border-color:rgba(255,63,63,.25);background:rgba(255,63,63,.05);padding:12px 16px;margin-bottom:24px;">
      <span style="color:var(--c-critical);font-size:11px;">! {data.postureError}</span>
    </div>
  {/if}

  <!-- Main content -->
  {#if data.posture}
    <div class="anim anim-2" style="margin-bottom:32px;">
      <PostureOverview posture={data.posture} history={data.history} />
    </div>

    <div class="anim anim-3">
      <div class="label mb-4">findings by tool</div>
      <ToolDrilldown findings={data.findings} repos={Object.keys(data.posture.by_repo)} />
    </div>
  {/if}

</div>
