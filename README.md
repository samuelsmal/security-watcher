# security-watcher

Daily watch for vulnerabilities and incidents that touch my stack (streaming, Azure + Databricks,
Kubernetes/edge/IaC, Python/ML/agents, the Java, JavaScript/Node.js/Bun, Rust and Python runtimes and
ecosystems, AWS/GCP/Snowflake, SAP, OT/ICS, delivery tooling, perimeter appliances, Linux on edge
nodes, databases and observability), judged with a dual-LLM design so that untrusted
third-party text never reaches a model that holds the profile, tools or the ability to notify.

| Step | Runs where | Sees | Does |
| --- | --- | --- | --- |
| 1. Collect | GitHub Actions `collect.yml`, daily 04:07 UTC | feeds | Pulls the sources below, keeps what matches `watchlist.json`, merges into the JSON file database `data/findings.json`. No LLM. All pipeline state is committed to the unprotected `data` branch, so `main` can require pull requests. |
| 2a. Policy | same workflow, `src/policy.js` | `profile.md` only (trusted) | **Privileged LLM** compiles the profile into `data/policy.json` (product weights, signal weights, thresholds). Runs only when `profile.md` changes; never when the policy has `"locked": true`. |
| 2b. Facts | same workflow, `src/judge.js` | one finding per call, no profile | **Quarantined LLM** returns typed facts (closed enums: products, event type, exploitation, vector, auth, impact, credentials at risk, fix available, injection suspected, plus a ≤ 200-character summary). One independent request per finding: one user message, no tools, no history. |
| 2c. Score | same workflow, `src/judge/score.js` | policy + facts + collector fields | **Deterministic scorer**: alert / watch / ignore and reasons built from enums and numbers. Writes `data/judgments.json` and `data/inbox.json`. |
| 3. Publish | same workflow, job `pages` | no model | Deploys `site/` plus `data/inbox.json` to [GitHub Pages](https://samuelsmal.github.io/security-watcher/): a static page with a strict Content-Security-Policy that renders every value as text. |
| 4. Notify | Claude scheduled task "Security watcher notify", daily 06:52 Europe/Zurich | counts and ids only | Runs `node src/notify.js` for the last 24 hours and sends a push notification for alerts judged in the last 24 hours. Prompt: `docs/notify-prompt.md`. |

### Why this shape

Findings are untrusted text and may contain prompt injection. Following the dual-LLM pattern of
CaMeL (Debenedetti et al., 2025): the privileged LLM never sees a finding; the quarantined LLM sees
one finding and nothing else, and its output is clamped by code to closed vocabularies
(`src/judge/schemas.js`). Its free-text summary is tainted: it is only displayed (as text, marked
"Source says"), never fed to another prompt. An injected finding can at most distort its own facts.
The scheduled task is an agent with tools, so it reads only `notify.js` output and writes nothing, which re-validates
ids and area names against strict patterns. Editing `data/policy.json` (with `"locked": true`)
re-scores everything without LLM calls.

Needs the repository secret `ANTHROPIC_API_KEY`. Without it the LLM steps skip and every finding
shows as pending. Models: `claude-haiku-5-5` (quarantined) and `claude-sonnet-5-5` (privileged),
overridable with the repository variables `QUARANTINED_MODEL` and `PRIVILEGED_MODEL`. At most 200
findings judged per run (each with one retry on unparsable output), 4 in parallel. Each judgment
records a hash of the extraction prompt: when the prompt changes, findings judged under the old one
are re-judged over the following runs (new and changed findings first) and keep their old verdict
until then.

## Verdicts: Alerts, Watch, Ignored

Every judged finding gets a score: **signal points × product weight ÷ 3**. Signal points come from the
facts (known exploited, exploited in the wild, malicious release, supply-chain compromise, vendor
breach, CVSS, remote code execution, network without authentication, credentials at risk, no fix).
Product weight (0–3) is how central the product is to `profile.md`. The thresholds live in
`data/policy.json` (currently alert 9, watch 4).

| Tab | Score | Meaning |
| --- | --- | --- |
| Alerts | ≥ alert threshold | Act today: exploited, compromised release, vendor breach exposing credentials, critical unauthenticated flaw in a core product |
| Watch | ≥ watch threshold | Read when you have time: relevant but not urgent |
| Ignored | below | Off-stack, false positives, marketing; kept 14 days |

Findings the judge classifies as **commentary** (opinion pieces, sponsored or vendor-contributed
articles, explainers, retrospectives that only mention an incident as background) are always
ignored unless known exploited or malicious. A specific false positive can be removed for good by
adding its URL to `exclude` in `sources.json`: the collector never stores it again and drops it on
the next run.

Findings whose relevance is unclear are capped at Watch. The page shows the same explanation.

## Triage in the browser

The page remembers, per browser (`localStorage`, nothing leaves the device), which findings you have
seen and dismissed. On the first visit everything listed counts as seen. After that, findings that
enter Alerts or Watch get a NEW marker until you dismiss them or click "Mark all as seen". Dismissed
findings fade and sink to the bottom ("Hide dismissed" removes them, "Undo" restores them). State is
kept per finding version (id + last change), so a dismissed finding that escalates (newly known
exploited, malicious release, higher severity, new area) comes back marked "Escalated since
dismissed". Entries for findings that left the inbox are pruned automatically.

## Sources

- **GitHub Advisory Database** (REST, `GITHUB_TOKEN`): reviewed and malware advisories for the
  watchlist packages (pip, Maven, Go, npm) and all GitHub Actions advisories.
- **CISA KEV**: watchlist vendors/products added in the last 30 days. Every stored finding whose
  CVE (or a CVE named in a news item) shows up in KEV is escalated and re-judged.
- **Kubernetes official CVE feed**.
- **Dedicated official feeds** (`sources.json` entries with an `area`, every item kept): CISA ICS
  advisories (OT/ICS), AWS security bulletins, Google Cloud security bulletins.
- **NVD CVE API 2.0**: new CVEs per `nvdKeywords`, kept only if the description matches a watchlist
  term. About 70 keywords take roughly 8 minutes without a key; an optional `NVD_API_KEY` secret
  raises the rate limit (5 → 50 requests per 30 s) and cuts that to under a minute. Linux kernel and
  perimeter appliances have no NVD keywords on purpose (volume); they arrive via KEV and news.
- **RSS/Atom feeds** (`sources.json`, each with `kind` and `enabled`). Policy: original reporting,
  official vendor/project channels, or research teams of established security vendors; no
  aggregators. Reporting: BleepingComputer, Krebs, SecurityWeek, The Record. Official: GitHub security
  blog, PyPI blog, HashiCorp security bulletins, Kubernetes blog. Research: Google Project Zero, Cisco
  Talos, Unit 42, Microsoft Threat Intelligence, Trail of Bits, Datadog Security Labs, Wiz Research,
  StepSecurity, Socket. The Hacker News (thehackernews.com) is switched off as an aggregator. Items need a watchlist term in title or summary. Switching a feed off also drops the
  findings that came only from it. The page's Sources tab lists every source with its last-run health.

A failing source is recorded in `data/status.json` and shown on the inbox page; it never fails the
run. The collector fails only when GHSA, KEV and NVD all fail.

## JSON file database

`data/findings.json` maps a finding id to one record: the CVE when known (GHSA advisories with a CVE
merge into it), else the GHSA id, else `news:<sha256(url)[:16]>`. A finding is re-judged only when
it is new or gains KEV, malware, a higher severity band or a new area. Records untouched for 120
days are pruned. The collector strips markup, control and bidi characters, keeps only `https`
links and caps lengths before anything is stored.

## Repository security

| Workflow | Tool | Checks |
| --- | --- | --- |
| `security.yml` | gitleaks | secrets in the full git history |
| | Trivy | vulnerabilities, secrets and misconfigurations in the tree (fails on high/critical) |
| | zizmor, actionlint | GitHub Actions hardening: template injection, excessive permissions, unpinned or impostor actions, credential persistence, Dependabot cooldown |
| | Semgrep CE | JavaScript/Node, command injection, secrets and Actions rules |
| | CodeQL | `security-extended` queries for JavaScript and Actions |
| `pr-checks.yml` | own checker (`src/review/checks.js`) | lists the sensitive areas a pull request touches, run from the base commit, no model, no secrets |
| `scorecard.yml` | OpenSSF Scorecard | repository supply-chain posture, published to the Scorecard API |
| all workflows | Harden-Runner | logs every outbound connection of each job (audit mode) |

Results land in the Security tab (SARIF). Supply-chain rules: zero npm dependencies; actions pinned
to commit SHAs and adopted only once a release is at least 7 days old; Dependabot proposes action
updates with a 7-day (30 for majors) cooldown; scanner versions are exact pins in `security.yml`
(`env:`), installed with `go install` (verified against the Go checksum database) or an exact pip
pin, never through wrapper actions. Dependabot cannot bump those `env:` pins: update them by hand,
with the same cooldown.

## Tuning

- `profile.md`: who the alerts are for and what counts (recompiles the policy on the next run).
- `watchlist.json` (terms, packages, KEV vendors, NVD keywords) and `sources.json`.
- `node --test` runs the tests; `node src/judge.js --dry-run` rebuilds the inbox without LLM calls.
- Backfill: run the collect workflow manually with a larger `days` input.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Code: [Apache License 2.0](LICENSE). Third-party data (advisories, CVE records, feed titles and
excerpts) is not covered by it and keeps its own terms; attributions are in [NOTICE](NOTICE).
