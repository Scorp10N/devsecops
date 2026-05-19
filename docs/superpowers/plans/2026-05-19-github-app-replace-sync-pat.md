# GitHub App: Replace SYNC_PAT Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the `SYNC_PAT` fine-grained PAT in two devsecops workflows with a GitHub App that mints short-lived tokens per run, eliminating the long-lived stored credential entirely.

**Architecture:** A GitHub App (`devsecops-automator`) is installed on `security-data`, `resumeforge`, and `resumeforge-cloud`. Each workflow run calls `actions/create-github-app-token` at the top to exchange the app's private key for a short-lived token (≤1 hour), then uses that token in place of `SYNC_PAT`. The private key stays in GitHub Actions secrets (same trust boundary as before), but the minted token is ephemeral — it can't be reused after the run ends.

**Tech Stack:** GitHub Apps, `actions/create-github-app-token@v1`, GitHub Actions secrets (`gh secret set`)

---

## File Map

| File | Change |
|------|--------|
| `.github/workflows/aggregate-findings.yml` | Add token-mint step; replace SYNC_PAT in clone step; remove dead SYNC_PAT env from push step |
| `.github/workflows/sync-configs.yml` | Add token-mint step; restructure matrix to include `name`; replace SYNC_PAT in checkout and create-pull-request steps |

---

## Task 1: Create the GitHub App (manual — GitHub UI)

This task has no code changes. It must be completed before any other task.

- [ ] **Step 1: Open GitHub App creation form**

  Navigate to: https://github.com/settings/apps/new
  (Scorp10N personal account — not an org page)

- [ ] **Step 2: Fill in app details**

  | Field | Value |
  |-------|-------|
  | GitHub App name | `devsecops-automator` |
  | Homepage URL | `https://github.com/Scorp10N/devsecops` |
  | Webhook → Active | **Uncheck** (no webhook needed) |

- [ ] **Step 3: Set repository permissions**

  Under "Repository permissions":

  | Permission | Level |
  |------------|-------|
  | Contents | Read and write |
  | Pull requests | Read and write |
  | Metadata | Read-only (auto-set, cannot change) |

  Leave all other permissions at "No access".

- [ ] **Step 4: Set installation scope**

  Under "Where can this GitHub App be installed?" → select **Only on this account**.

- [ ] **Step 5: Create the app**

  Click "Create GitHub App". You land on the app settings page.

  **Note the App ID** (a number like `1234567`) displayed at the top of the page — you need it in Task 2.

- [ ] **Step 6: Generate a private key**

  Scroll to the "Private keys" section → click "Generate a private key".

  A `.pem` file downloads automatically. Note where it saved (e.g. `~/Downloads/devsecops-automator.YYYY-MM-DD.private-key.pem`).

- [ ] **Step 7: Install the app on the three target repos**

  On the same app settings page, click "Install App" in the left sidebar → Install → "Only select repositories" → select:
  - `Scorp10N/security-data`
  - `Scorp10N/resumeforge`
  - `Scorp10N/resumeforge-cloud`

  Click "Install".

---

## Task 2: Store App Credentials as GitHub Secrets

- [ ] **Step 1: Set `DEVSECOPS_APP_ID`**

  Replace `<your-app-id>` with the numeric ID from Task 1 Step 5:

  ```bash
  gh secret set DEVSECOPS_APP_ID --body "<your-app-id>" -R Scorp10N/devsecops
  ```

  Expected: `✓ Set Actions secret DEVSECOPS_APP_ID for Scorp10N/devsecops`

- [ ] **Step 2: Set `DEVSECOPS_APP_PRIVATE_KEY`**

  Replace the path with wherever the `.pem` downloaded:

  ```bash
  gh secret set DEVSECOPS_APP_PRIVATE_KEY \
    --body "$(cat ~/Downloads/devsecops-automator.*.private-key.pem)" \
    -R Scorp10N/devsecops
  ```

  Expected: `✓ Set Actions secret DEVSECOPS_APP_PRIVATE_KEY for Scorp10N/devsecops`

- [ ] **Step 3: Verify both secrets are listed**

  ```bash
  gh secret list -R Scorp10N/devsecops | grep -E "DEVSECOPS_APP|SYNC_PAT"
  ```

  Expected output (SYNC_PAT still present — not deleted yet):
  ```
  DEVSECOPS_APP_ID          Actions  Updated <today>
  DEVSECOPS_APP_PRIVATE_KEY Actions  Updated <today>
  SYNC_PAT                  Actions  Updated <date>
  ```

- [ ] **Step 4: Securely delete the local private key**

  ```bash
  rm ~/Downloads/devsecops-automator.*.private-key.pem
  ```

---

## Task 3: Update `aggregate-findings.yml`

**Files:**
- Modify: `.github/workflows/aggregate-findings.yml:15` (after the devsecops checkout step, before "Install oras")
- Modify: `.github/workflows/aggregate-findings.yml:27-31` (Clone security-data step)
- Modify: `.github/workflows/aggregate-findings.yml:122-124` (Push step — remove dead SYNC_PAT env)

- [ ] **Step 1: Add the token-mint step after the devsecops checkout**

  Insert after the `actions/checkout` step (currently ends around line 17) and before the "Install oras" step:

  ```yaml
      - name: Generate app token
        id: app-token
        uses: actions/create-github-app-token@v1
        with:
          app-id: ${{ secrets.DEVSECOPS_APP_ID }}
          private-key: ${{ secrets.DEVSECOPS_APP_PRIVATE_KEY }}
          repositories: security-data
  ```

  > **Pinning note:** `actions/create-github-app-token@v1` matches the SHA-pinning convention used in this repo. To get the pinned SHA: `gh api repos/actions/create-github-app-token/git/refs/tags/v1 --jq '.object.sha'` and replace `@v1` with `@<sha>`.

- [ ] **Step 2: Replace the "Clone security-data" step**

  Replace (lines ~27-31):
  ```yaml
      - name: Clone security-data
        env:
          SYNC_PAT: ${{ secrets.SYNC_PAT }}
        run: |
          git clone "https://x-access-token:${SYNC_PAT}@github.com/Scorp10N/security-data.git" sd
  ```

  With:
  ```yaml
      - name: Clone security-data
        env:
          APP_TOKEN: ${{ steps.app-token.outputs.token }}
        run: |
          git clone "https://x-access-token:${APP_TOKEN}@github.com/Scorp10N/security-data.git" sd
  ```

- [ ] **Step 3: Remove the dead SYNC_PAT env from "Push to security-data"**

  The push step declared `SYNC_PAT` as an env var but never used it in the shell — the token is embedded in the remote URL set during clone. Remove the env block entirely.

  Replace (lines ~122-125):
  ```yaml
      - name: Push to security-data
        env:
          SYNC_PAT: ${{ secrets.SYNC_PAT }}
        run: |
  ```

  With:
  ```yaml
      - name: Push to security-data
        run: |
  ```

- [ ] **Step 4: Verify the diff looks correct**

  ```bash
  git diff .github/workflows/aggregate-findings.yml
  ```

  Expected: 3 hunks — added token step, swapped SYNC_PAT→APP_TOKEN in clone, removed env block from push. No other lines changed.

- [ ] **Step 5: Commit**

  ```bash
  git add .github/workflows/aggregate-findings.yml
  git commit -m "ci: replace SYNC_PAT with GitHub App token in aggregate-findings"
  ```

---

## Task 4: Update `sync-configs.yml`

**Files:**
- Modify: `.github/workflows/sync-configs.yml` (matrix structure + token-mint step + two token references)

The `actions/create-github-app-token` `repositories` input takes repo names without the owner prefix. Since the matrix currently uses `Scorp10N/resumeforge` format, the matrix must be restructured to `include:` form so each entry also carries the bare repo name.

- [ ] **Step 1: Restructure the matrix to carry the bare repo name**

  Replace:
  ```yaml
      strategy:
        fail-fast: false
        matrix:
          repo:
            - Scorp10N/resumeforge
            - Scorp10N/resumeforge-cloud
  ```

  With:
  ```yaml
      strategy:
        fail-fast: false
        matrix:
          include:
            - repo: Scorp10N/resumeforge
              name: resumeforge
            - repo: Scorp10N/resumeforge-cloud
              name: resumeforge-cloud
  ```

  The job name `${{ matrix.repo }}` continues to work unchanged — `matrix.repo` still exists.

- [ ] **Step 2: Add the token-mint step before "Checkout devsecops"**

  Insert as the first step in the job (before the existing `actions/checkout` step):

  ```yaml
      steps:
      - name: Generate app token
        id: app-token
        uses: actions/create-github-app-token@v1
        with:
          app-id: ${{ secrets.DEVSECOPS_APP_ID }}
          private-key: ${{ secrets.DEVSECOPS_APP_PRIVATE_KEY }}
          repositories: ${{ matrix.name }}
  ```

  > The token is scoped only to the single matrix repo being processed in this job — not to all target repos at once.

- [ ] **Step 3: Replace SYNC_PAT in the "Checkout ${{ matrix.repo }}" step**

  Replace:
  ```yaml
      - name: Checkout ${{ matrix.repo }}
        uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5  # v4
        with:
          repository: ${{ matrix.repo }}
          token: ${{ secrets.SYNC_PAT }}
          path: target
  ```

  With:
  ```yaml
      - name: Checkout ${{ matrix.repo }}
        uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5  # v4
        with:
          repository: ${{ matrix.repo }}
          token: ${{ steps.app-token.outputs.token }}
          path: target
  ```

- [ ] **Step 4: Replace SYNC_PAT in the "Create or update sync PR" step**

  Replace:
  ```yaml
      - name: Create or update sync PR
        uses: peter-evans/create-pull-request@22a9089034f40e5a961c8808d113e2c98fb63676  # v7.0.11
        with:
          token: ${{ secrets.SYNC_PAT }}
          path: target
  ```

  With:
  ```yaml
      - name: Create or update sync PR
        uses: peter-evans/create-pull-request@22a9089034f40e5a961c8808d113e2c98fb63676  # v7.0.11
        with:
          token: ${{ steps.app-token.outputs.token }}
          path: target
  ```

- [ ] **Step 5: Verify the diff**

  ```bash
  git diff .github/workflows/sync-configs.yml
  ```

  Expected: 4 hunks — matrix restructure, added token step, two `secrets.SYNC_PAT` → `steps.app-token.outputs.token` replacements.

- [ ] **Step 6: Commit**

  ```bash
  git add .github/workflows/sync-configs.yml
  git commit -m "ci: replace SYNC_PAT with GitHub App token in sync-configs"
  ```

---

## Task 5: Trigger and Verify Both Workflows

- [ ] **Step 1: Push to GitHub**

  ```bash
  git push
  ```

- [ ] **Step 2: Trigger aggregate-findings manually**

  ```bash
  gh workflow run aggregate-findings.yml -R Scorp10N/devsecops
  ```

  Watch the run:
  ```bash
  gh run watch -R Scorp10N/devsecops $(gh run list -R Scorp10N/devsecops --workflow aggregate-findings.yml --limit 1 --json databaseId --jq '.[0].databaseId')
  ```

  Expected: all steps green, "Generate app token" step shows token issued, "Push to security-data" succeeds.

- [ ] **Step 3: Verify a commit appeared in security-data**

  ```bash
  gh api repos/Scorp10N/security-data/commits --jq '.[0] | {sha: .sha[:7], message: .commit.message, author: .commit.author.name}'
  ```

  Expected: a commit by `Security Bot` with message `findings: aggregated <today>`.

- [ ] **Step 4: Trigger sync-configs manually (touch a config file)**

  sync-configs only fires on push to `main` when `configs/**` changes. Trigger it by making a no-op change:

  ```bash
  # Add a blank line and remove it — just to trigger the path filter
  echo "" >> configs/semgrep.yml && git add configs/semgrep.yml
  git commit -m "chore: trigger sync-configs smoke test"
  git push
  ```

  Watch:
  ```bash
  gh run watch -R Scorp10N/devsecops $(gh run list -R Scorp10N/devsecops --workflow sync-configs.yml --limit 1 --json databaseId --jq '.[0].databaseId')
  ```

  Expected: both matrix jobs (resumeforge, resumeforge-cloud) succeed. Each "Generate app token" step is scoped to its own repo name.

- [ ] **Step 5: Confirm PRs opened in target repos (or already up-to-date)**

  ```bash
  gh pr list -R Scorp10N/resumeforge --label automated
  gh pr list -R Scorp10N/resumeforge-cloud --label automated
  ```

  Expected: either a PR listed on `chore/sync-security-configs`, or "no open pull requests" if configs were already in sync.

- [ ] **Step 6: Revert the no-op commit if configs were already in sync**

  If the sync-configs run produced no actual diff in the target repos, revert the trailing blank line:

  ```bash
  git revert HEAD --no-edit
  git push
  ```

---

## Task 6: Delete SYNC_PAT

Only run this task after both workflows pass in Task 5.

- [ ] **Step 1: Confirm no remaining SYNC_PAT references**

  ```bash
  grep -r "SYNC_PAT" ~/Projects/devsecops/.github/workflows/
  ```

  Expected: no output. If any file still references it, do not proceed.

- [ ] **Step 2: Delete the secret**

  ```bash
  gh secret delete SYNC_PAT -R Scorp10N/devsecops
  ```

  Expected: `✓ Deleted secret SYNC_PAT from Scorp10N/devsecops`

- [ ] **Step 3: Verify it's gone**

  ```bash
  gh secret list -R Scorp10N/devsecops | grep SYNC_PAT
  ```

  Expected: no output.

- [ ] **Step 4: Commit a note in CLAUDE.md**

  Add to `.claude/CLAUDE.md` (or create if absent in this repo):

  ```bash
  cat >> .claude/CLAUDE.md << 'EOF'

  ## CI Credentials

  Cross-repo automation (aggregate-findings, sync-configs) uses the `devsecops-automator` GitHub App.
  Secrets: `DEVSECOPS_APP_ID`, `DEVSECOPS_APP_PRIVATE_KEY` (stored in devsecops Actions secrets).
  App installed on: security-data, resumeforge, resumeforge-cloud.
  To rotate the key: Settings → Developer settings → GitHub Apps → devsecops-automator → Private keys → Generate new → update secret → delete old key.
  EOF
  ```

  ```bash
  git add .claude/CLAUDE.md
  git commit -m "docs: document devsecops-automator GitHub App"
  git push
  ```

---

## Verification Checklist

- [ ] `gh secret list -R Scorp10N/devsecops` shows `DEVSECOPS_APP_ID` and `DEVSECOPS_APP_PRIVATE_KEY`, no `SYNC_PAT`
- [ ] `aggregate-findings.yml` run shows "Generate app token" step + successful push to security-data
- [ ] `sync-configs.yml` runs show per-job token scoped to each repo name
- [ ] `grep -r SYNC_PAT .github/` returns empty
- [ ] Local private key `.pem` deleted from `~/Downloads/`
