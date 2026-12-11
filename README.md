# security-watcher

Daily watch for vulnerabilities and incidents that touch my stack (streaming, Azure + Databricks,
Kubernetes/edge/IaC, Python/ML/agents). Same two-step shape as `job-hunt`.

| Step | Runs where | What it does |
| --- | --- | --- |
| 1. Collect | GitHub Actions, `.github/workflows/collect.yml`, daily 04:07 UTC | Pulls the sources below, keeps what matches `watchlist.json`, merges into the JSON file database `data/findings.json`, writes `data/status.json`, commits to `main`. Deterministic, no LLM. |
| 2. Judge | Claude scheduled task "Security watch judge", daily 06:52 Europe/Zurich | Checks out `main`, runs `node src/pending.js --since <cursor>`, judges each new or changed finding as alert / watch / ignore, writes results to the [Security inbox](https://claude.ai/artifact/WszgZVzmRkKMGhnAD8wLuK) page database, and sends a push notification when there is an alert. |

## Sources

- **GitHub Advisory Database** (REST, `GITHUB_TOKEN`): reviewed and malware advisories for the
  watchlist packages (pip, Maven, Go, npm) and all GitHub Actions advisories.
- **CISA KEV**: watchlist vendors/products added in the last 30 days. Every stored finding whose
  CVE (or a CVE named in a news item) shows up in KEV is escalated and re-judged.
- **Kubernetes official CVE feed**.
- **NVD CVE API 2.0**: new CVEs per `nvdKeywords`, kept only if the description matches a watchlist
  term. Optional `NVD_API_KEY` repository secret speeds this up (5 → 50 requests / 30 s).
- **RSS/Atom feeds** (`sources.json`): The Hacker News, BleepingComputer, Krebs, SecurityWeek, The
  Record, StepSecurity, Socket, Wiz, GitHub security blog, PyPI blog, MSRC blog, HashiCorp security
  category, Kubernetes blog. Items need a watchlist term in title or summary. This is how vendor
  breaches and supply-chain incidents (compromised PyPI releases, hijacked Actions, vendor hacks)
  are caught.

A failing source is recorded in `data/status.json` and shown on the inbox page; it never fails the
run. The run fails only when GHSA, KEV and NVD all fail.

## JSON file database

`data/findings.json` maps a finding id to one record. Ids: the CVE when known (GHSA advisories with a
CVE merge into it), else the GHSA id, else `news:<sha256(url)[:16]>`. A record keeps `firstSeen`,
`changedAt` and `changes`; a finding is re-queued for the judge only when it is new or gains KEV,
malware, a higher severity band (high/critical) or a new area. Records untouched for 120 days are
pruned. `prior` (0–10, from KEV, malware, CVSS, direct package match, areas) is a hint for the judge.

## Untrusted text

Titles and summaries come from third parties. The collector strips markup, control and bidi
characters, keeps only `https` links and caps lengths (title 200, summary 600; the judge sees 300).
The judge treats finding text as data, never visits finding URLs, never writes to this repo, and
builds push-notification text only from ids and area names. The page renders every value as text.
This is lighter than job-hunt's dual-LLM split (ADR 7 there): the judge is an agent that reads
finding text, so a crafted headline could at worst skew its own verdict or cause a spurious alert.
Moving the per-finding classification into Actions with an API key (quarantined calls) is the
upgrade path if that becomes a problem.

## Tuning

- Edit `watchlist.json` (terms, packages, KEV vendors, NVD keywords) or `sources.json`.
- `node --test` runs the fixture tests; `node src/collect.js --only feeds --days 7` runs one source
  locally (needs open network).
- Backfill: run the workflow manually with a larger `days` input.
