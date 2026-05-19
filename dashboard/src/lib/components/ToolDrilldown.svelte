<script lang="ts">
  import type { NormalizedFindings } from '$lib/types';

  let {
    findings,
    repos,
  }: {
    findings: Record<string, NormalizedFindings>;
    repos: string[];
  } = $props();

  const TOOLS = ['trivy', 'pip-audit', 'govulncheck', 'trufflehog', 'semgrep'];
  const SEVERITY_DOT: Record<string, string> = {
    critical: 'bg-red-500',
    high: 'bg-orange-500',
    medium: 'bg-yellow-400',
    low: 'bg-blue-400',
    info: 'bg-gray-300',
  };

  let expanded = $state(new Set<string>());

  function toggle(id: string) {
    const next = new Set(expanded);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    expanded = next;
  }

  function findingsByTool(repoFindings: NormalizedFindings, tool: string) {
    return repoFindings.findings.filter((f) => f.tool === tool);
  }
</script>

<style>
  .detail {
    max-height: 0;
    overflow: hidden;
    transition: max-height 0.2s ease;
  }
  .detail.open {
    max-height: 200px;
  }
</style>

<div class="space-y-8">
  {#each repos as repo}
    {@const repoFindings = findings[repo]}
    <div>
      <h2 class="text-lg font-semibold mb-3">{repo}</h2>

      {#if !repoFindings}
        <p class="text-sm text-gray-400">No scan data yet.</p>
      {:else}
        <div class="grid grid-cols-1 gap-3">
          {#each TOOLS as tool}
            {@const toolFindings = findingsByTool(repoFindings, tool)}
            <div class="border rounded-lg p-4">
              <div class="flex justify-between items-center mb-2">
                <span class="text-sm font-medium capitalize">{tool}</span>
                <span class="text-sm text-gray-500">
                  {toolFindings.length} finding{toolFindings.length !== 1 ? 's' : ''}
                </span>
              </div>

              {#if toolFindings.length === 0}
                <p class="text-xs text-green-600">✓ Clean</p>
              {:else}
                <ul class="space-y-1">
                  {#each toolFindings as f}
                    {@const isOpen = expanded.has(f.id)}
                    <li class="text-xs">
                      <!-- Clickable title row -->
                      <button
                        class="w-full flex items-start gap-2 text-left py-1 hover:bg-gray-50 rounded"
                        onclick={() => toggle(f.id)}
                        aria-expanded={isOpen}
                      >
                        <span
                          class="mt-1 w-2 h-2 rounded-full flex-shrink-0 {SEVERITY_DOT[f.severity] ?? 'bg-gray-300'}"
                        ></span>
                        <span class="flex-1">
                          {f.title}
                          {#if f.package}
                            <span class="text-gray-400"> — {f.package}{f.version ? ` ${f.version}` : ''}</span>
                          {/if}
                          {#if f.fix_version}
                            <span class="text-green-600"> → {f.fix_version}</span>
                          {/if}
                        </span>
                        <span class="text-gray-400 ml-2">{isOpen ? '▼' : '▶'}</span>
                      </button>

                      <!-- Expandable detail block -->
                      <div class="detail {isOpen ? 'open' : ''}" aria-hidden={!isOpen}>
                        <div class="ml-4 mt-1 p-2 bg-gray-50 rounded text-gray-700 leading-relaxed">
                          {f.description}
                          {#if f.url}
                            <a
                              href={f.url}
                              target="_blank"
                              rel="noreferrer"
                              class="block mt-1 text-blue-600 hover:underline"
                            >→ Advisory</a>
                          {/if}
                        </div>
                      </div>
                    </li>
                  {/each}
                </ul>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/each}
</div>
