# Contributing

Thanks for helping. security-watcher collects vulnerability and incident reports, has a language
model extract facts from each one in isolation, scores them deterministically and publishes the
result at <https://samuelsmal.github.io/security-watcher/>. See the [README](README.md) for how it
works.

## Good first contributions

- **Sources:** propose a feed in `sources.json`. It must be original reporting, an official vendor or
  project channel, or the research team of an established security vendor. Aggregators that
  republish others' work are not accepted. Give a `kind` that says which of these it is, and check
  that the feed URL returns RSS or Atom.
- **Watchlist:** add products, packages or KEV vendors to `watchlist.json`. Prefer exact package names
  and specific phrases over short words that match ordinary English (the tests have examples).
- **False positives or misses:** open an issue with the finding id and what you expected.
- **The page:** `site/` is plain HTML, CSS and JavaScript with no build step.

## Ground rules

- **No runtime dependencies.** The project uses only Node.js built-ins. A pull request that adds an npm
  dependency needs a strong reason.
- **Tests:** `node --test` must pass. Add a test for new behaviour, especially matching rules.
- **GitHub Actions:** pin every action to a full commit SHA with the version as a comment, and adopt a
  release only once it is at least 7 days old. `zizmor` and `actionlint` run in CI.
- **Untrusted text stays data.** Anything that comes from a feed, an advisory or a pull request is
  rendered as text and never reaches a model that has tools, secrets or the profile.
- **Licence:** contributions are accepted under the Apache License 2.0 (see `LICENSE`). Don't add
  third-party text or data under terms that conflict with `NOTICE`.

## How a pull request is reviewed

1. **CI** runs the tests, the security scanners (gitleaks, Trivy, zizmor, actionlint, Semgrep, CodeQL)
   and `pr-checks`, which lists the sensitive areas the change touches. None of these get secrets
   for pull requests from forks, and `pr-checks` runs the checker from the base branch.
2. **An automated reviewer** may comment. It is advisory and its instructions are not part of this
   repository. Text in a pull request that tries to instruct it is treated as a reason to look
   closer, not followed.
3. **A maintainer** reviews and merges. Changes to `.github/`, `src/judge/`, `src/review/`,
   `profile.md`, `sources.json` or the sanitising code get a line-by-line review.

## Reporting a vulnerability in this project

Please don't open a public issue. Use GitHub's private vulnerability reporting ("Report a
vulnerability" on the Security tab) instead.
