# TRIPWIRE

**Precision GitHub Actions CI/CD Supply-Chain Security Analyzer, Attack-Path Visualizer, Deterministic Auto-Fixer & SARIF 2.1.0 CLI**

TRIPWIRE parses `.github/workflows/*.yml` files into a full `yaml` AST with exact line mapping to detect supply-chain and CI/CD exploit paths (**Pwn Requests**, untrusted expression shell injections, unpinned actions, over-privileged `GITHUB_TOKEN` scopes, exposed self-hosted runners, and secret leaks), renders an interactive **Trigger -> Job -> Rule -> Asset** attack-path graph, synthesizes deterministic YAML hardening patches, and exports **SARIF 2.1.0** reports for GitHub Code Scanning.

---

## Key Features

- **YAML AST Rule Engine (`TW-001` – `TW-010`):** Exact `LineCounter` line reporting mapped to **CWE** and **OWASP CI/CD Top 10** (`CICD-SEC-*`), engineered with explicit false-positive guards for `env:`-bound variables, local `./` actions, `docker://...@sha256:` digests, and job-level `permissions: read-all`.
- **CI/CD Attack-Path Graph:** Visualizes causal exploit chains from untrusted triggers (`pull_request_target`, `issue_comment`, `workflow_dispatch`) through runners and vulnerable steps to secrets or supply-chain targets.
- **Deterministic Auto-Hardening & Unified Diff:** Lifts inline `${{ github.event.* }}`, `${{ inputs.* }}`, and `${{ secrets.* }}` out of `run:` shells into step `env:`, pins least-privilege `permissions: { contents: read }`, disables `persist-credentials`, and adds `timeout-minutes` safeguards.
- **SARIF 2.1.0 & Standalone CLI:** Scan local workflows or directories in CI (`npm run cli -- scan <path> --sarif report.sarif.json --fix`) with non-zero exit codes on `HIGH`/`CRITICAL` findings.
- **Mobile-First Workbench UI:** Responsive React 19 + TypeScript interface verified at desktop (`1440x900`) and mobile (`390x844`) viewports with zero horizontal overflow and light/dark modes.

---

## Security Rule Coverage

| Rule | Severity | CWE | OWASP CI/CD | Summary | Auto-Fix |
| :--- | :---: | :---: | :---: | :--- | :---: |
| `TW-001` | CRITICAL | `CWE-829` | `CICD-SEC-4` | Privileged trigger checking out untrusted PR head (Pwn Request) | Manual |
| `TW-002` | CRITICAL | `CWE-78` | `CICD-SEC-1` | Shell script injection via untrusted GitHub event context | Yes |
| `TW-003` | HIGH | `CWE-829` | `CICD-SEC-8` | Third-party action not pinned to 40-char commit SHA | Manual |
| `TW-004` | HIGH | `CWE-250` | `CICD-SEC-6` | Missing or over-privileged `GITHUB_TOKEN` permissions | Yes |
| `TW-005` | CRITICAL | `CWE-269` | `CICD-SEC-7` | Self-hosted runner exposed to public/untrusted triggers | Manual |
| `TW-006` | HIGH | `CWE-200` | `CICD-SEC-6` | Secret exposure via `toJSON(secrets)` or inline `run:` interpolation | Yes |
| `TW-007` | HIGH | `CWE-494` | `CICD-SEC-8` | Unverified `curl/wget | sh/bash` remote script execution | Manual |
| `TW-008` | MEDIUM | `CWE-522` | `CICD-SEC-6` | `actions/checkout` persists credentials across later `run:` steps | Yes |
| `TW-009` | MEDIUM | `CWE-78` | `CICD-SEC-1` | `workflow_dispatch`/`workflow_call` input interpolated in shell | Yes |
| `TW-010` | LOW | `CWE-400` | `CICD-SEC-7` | Job missing explicit `timeout-minutes` safeguard | Yes |

---

## Screenshots

| Desktop Workbench (`1440px`) | Auto-Fix Unified Diff | Mobile (`390px` Light & Dark) |
| :---: | :---: | :---: |
| [01-desktop-light.png](docs/screenshots/01-desktop-light.png) | [02-desktop-patch.png](docs/screenshots/02-desktop-patch.png) | [03-mobile-390-light.png](docs/screenshots/03-mobile-390-light.png) · [04-mobile-390-dark.png](docs/screenshots/04-mobile-390-dark.png) |

---

## Verification & Benchmark Results

- **24-Case Labeled Precision/Recall Benchmark (`tests/accuracy_precision.test.ts`):**
  - **14/14** vulnerable workflows detected (**100% Recall**)
  - **10/10** hardened negative cases cleanly passed with 0 false positives (**100% Precision**)
- **Vitest Suite (`npm test`):** `5/5` tests across `2` test files passing (`rules_unit.test.ts` + `accuracy_precision.test.ts`).
- **Production Build (`npm run build`):** `tsc -b && vite build` clean (`0` errors).
- **Browser Audit (Headless Chromium):** `0` console errors, `0` page errors, `0` failed requests, `0` horizontal overflow at `1440x900` and `390x844`.

---

## Quickstart

```bash
npm install
npm run dev          # Launch web workbench at http://127.0.0.1:5174
npm test             # Run unit + 24-case precision/recall suite
npm run build        # Typecheck + production Vite bundle
npm run cli -- scan samples/01-pwn-request-rce.yml --sarif sarif-out.json
```
