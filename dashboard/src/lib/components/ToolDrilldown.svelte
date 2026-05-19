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

  const SEV_DOT_CLASS: Record<string, string> = {
    critical: 'dot dot-critical',
    high:     'dot dot-high',
    medium:   'dot dot-medium',
    low:      'dot dot-low',
    info:     'dot dot-info',
  };

  const SEV_PILL: Record<string, string> = {
    critical: 'pill pill-critical',
    high:     'pill pill-high',
    medium:   'pill pill-medium',
    low:      'pill pill-low',
    info:     '',
  };

  let expanded = $state(new Set<string>());

  function toggle(id: string) {
    const next = new Set(expanded);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    expanded = next;
  }

  function byTool(rf: NormalizedFindings, tool: string) {
    return rf.findings.filter((f) => f.tool === tool);
  }

  function toolSummary(rf: NormalizedFindings, tool: string): string {
    const fs = byTool(rf, tool);
    if (fs.length === 0) return '';
    const crit = fs.filter(f => f.severity === 'critical').length;
    const high = fs.filter(f => f.severity === 'high').length;
    if (crit > 0) return `${crit}c`;
    if (high > 0) return `${high}h`;
    return `${fs.length}`;
  }
</script>

<div style="display:flex;flex-direction:column;gap:24px;">
  {#each repos as repo}
    {@const repoName = repo.split('/')[1] ?? repo}
    {@const rf = findings[repo]}

    <div>
      <!-- Repo heading -->
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
        <div class="label">{repoName}</div>
        {#if !rf}
          <span style="font-size:10px;color:var(--txt-3);">— no scan data</span>
        {/if}
      </div>

      {#if rf}
        <div style="display:flex;flex-direction:column;gap:6px;">
          {#each TOOLS as tool}
            {@const toolFindings = byTool(rf, tool)}
            {@const summary = toolSummary(rf, tool)}
            {@const hasFindings = toolFindings.length > 0}

            <div class="card" style="{hasFindings ? 'border-color:rgba(255,255,255,0.09)' : ''}">
              <!-- Tool header -->
              <div style="display:flex;align-items:center;gap:10px;padding:10px 14px;
                border-bottom:{hasFindings ? '1px solid var(--border)' : 'none'};">
                <span style="font-size:11px;font-weight:500;color:{hasFindings ? 'var(--txt)' : 'var(--txt-3)'};
                  letter-spacing:0.04em;flex:1;">{tool}</span>
                {#if hasFindings}
                  <span class="pill {summary.includes('c') ? 'pill-critical' : summary.includes('h') ? 'pill-high' : 'pill-medium'}">
                    {toolFindings.length} finding{toolFindings.length !== 1 ? 's' : ''}
                  </span>
                {:else}
                  <span style="font-size:10px;color:var(--c-clean);">✓ clean</span>
                {/if}
              </div>

              <!-- Findings list -->
              {#if hasFindings}
                <ul style="margin:0;padding:0;list-style:none;">
                  {#each toolFindings as f}
                    {@const isOpen = expanded.has(f.id)}
                    <li style="border-bottom:1px solid var(--border);" class:last-child={false}>
                      <button
                        onclick={() => toggle(f.id)}
                        aria-expanded={isOpen}
                        style="width:100%;display:flex;align-items:flex-start;gap:10px;
                          padding:8px 14px;text-align:left;background:none;border:none;
                          cursor:pointer;transition:background 0.12s;
                          {isOpen ? 'background:var(--bg-row);' : ''}"
                        onmouseenter={(e) => !(e.currentTarget as HTMLElement).getAttribute('aria-expanded') === false && ((e.currentTarget as HTMLElement).style.background = 'var(--bg-card-h)')}
                        onmouseleave={(e) => (e.currentTarget as HTMLElement).style.background = isOpen ? 'var(--bg-row)' : ''}
                      >
                        <span class="{SEV_DOT_CLASS[f.severity] ?? 'dot dot-info'}" style="margin-top:5px;"></span>
                        <span style="flex:1;min-width:0;">
                          <span style="font-size:11px;color:var(--txt);display:block;line-height:1.5;">
                            {f.title}
                          </span>
                          {#if f.package}
                            <span style="font-size:10px;color:var(--txt-2);">
                              {f.package}{f.version ? ` ${f.version}` : ''}
                              {#if f.fix_version}
                                <span style="color:var(--c-clean);margin-left:4px;">→ {f.fix_version}</span>
                              {/if}
                            </span>
                          {/if}
                        </span>
                        <span style="font-size:9px;color:var(--txt-3);margin-top:4px;margin-left:4px;flex-shrink:0;">
                          {isOpen ? '▾' : '▸'}
                        </span>
                      </button>

                      <!-- Detail accordion -->
                      <div class="detail {isOpen ? 'open' : ''}" aria-hidden={!isOpen}>
                        <div style="padding:10px 14px 10px 36px;background:rgba(0,0,0,0.2);
                          border-top:1px solid var(--border);">
                          <p style="font-size:11px;color:var(--txt-2);line-height:1.7;margin:0 0 6px;">
                            {f.description}
                          </p>
                          {#if f.url}
                            <a href={f.url} target="_blank" rel="noreferrer"
                              style="font-size:10px;color:var(--c-acc);text-decoration:none;
                                display:inline-flex;align-items:center;gap:4px;letter-spacing:0.04em;"
                              onmouseenter={(e) => (e.currentTarget as HTMLElement).style.textDecoration = 'underline'}
                              onmouseleave={(e) => (e.currentTarget as HTMLElement).style.textDecoration = 'none'}
                            >
                              → advisory
                            </a>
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
