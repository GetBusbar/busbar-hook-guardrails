<!-- SPDX-License-Identifier: Apache-2.0 -->
# Gitleaks default rules (vendored)

| | |
|---|---|
| Upstream | https://github.com/gitleaks/gitleaks |
| Version | v8.30.1 (tag commit `83d9cd684c87d95d656c1458ef04895a7f1cbd8e`) |
| Files | `config/gitleaks.toml` → `gitleaks.toml`, `LICENSE` → `LICENSE`, both verbatim |
| SHA-256 of `gitleaks.toml` | `e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf` |
| Licence | MIT (Copyright (c) 2019 Zachary Rice), see `LICENSE` |

`build/gitleaks.rs` converts `gitleaks.toml` at build time into the variants of `secrets.gitleaks`
(GUARDRAILS §4.2, work unit W0g). Nothing here is edited by hand: every difference from Gitleaks is made by the
converter and listed below. The build fails if the counts below stop holding, so a version bump is deliberate.

## What is kept

| | Rules |
|---|---|
| In `gitleaks.toml` | 222 |
| Kept here, as `secrets.gitleaks/<rule id>` | 220 |
| Moved | 1: `generic-api-key` runs in `secrets.entropy` |
| Dropped | 1: `pkcs12-file` matches a file path only, there is no content to scan |
| Kept regex-only, default `log` | 4: `freemius-secret-key`, `hashicorp-tf-password`, `kubernetes-secret-yaml`, `nuget-config-password` |

Every other kept rule defaults to `block`.

**Families** (one per rule; addressed as `@<family>`, used as the metric label). The map is the `FAMILIES` table
in `build/gitleaks.rs` (longest rule-id prefix wins):

| Family | Rules | Covers |
|---|---|---|
| `cloud` | 35 | AWS, Azure, GCP, Alibaba, Cloudflare, DigitalOcean, Fly.io, Heroku, HashiCorp (Terraform, Vault), Kubernetes, Yandex, Databricks, Confluent, PlanetScale, Pulumi… |
| `scm` | 30 | GitHub, GitLab, Bitbucket, Sourcegraph, CI/CD (Drone, Travis, Harness, Octopus Deploy), Codecov, Sonar, Snyk |
| `registry` | 11 | npm, PyPI, RubyGems, Clojars, NuGet, Artifactory, JFrog, Sidekiq Enterprise gems |
| `ai` | 11 | OpenAI, Anthropic, Cohere, Hugging Face, Perplexity (Gitleaks names one rule `nytimes-access-token` but it matches `pplx-` keys), Private AI, Amazon Bedrock |
| `payments` | 17 | Stripe, Square, Plaid, Flutterwave, GoCardless, Finicity, Coinbase, Kraken, KuCoin, Bittrex |
| `comms` | 38 | Slack, Discord, Telegram, Microsoft Teams, Mattermost, Gitter, Intercom, Twilio, SendGrid, Sendinblue, Mailchimp, Mailgun, MessageBird, Sendbird, Twitter, Facebook, LinkedIn |
| `saas` | 72 | Other services (Atlassian, Datadog, Grafana, New Relic, Sentry, Shopify, Okta, 1Password, Doppler, Dropbox, Notion, Zendesk…) |
| `other` | 6 | `private-key`, `jwt`, `jwt-base64`, `age-secret-key`, `curl-auth-header`, `curl-auth-user` |

## Parity differences

### Paths

1. **No paths are matched.** The hook sees wire bytes, not files.
   - The four rules with a `path` are kept regex-only and default to `log`, because matching anywhere widens them.
   - `pkcs12-file` (path only) is dropped.
   - Global allowlist `paths` (25 entries) are dropped. Content from lock files, vendored code or images is
     scanned like any other text.
   - Per-rule allowlists that hold only paths are dropped: `github-app-token` and `github-pat` (both
     `@octokit/auth-token/README.md`). Their example tokens are no longer allowed by path.
   - The one `condition = "AND"` allowlist that pairs paths with line regexes (BitBake `LICENSE`/`SRC` lines) belongs
     to `generic-api-key`, which moved to `secrets.entropy`. Without paths it can never match, which is stricter
     than Gitleaks.

### Secret groups

2. **One fixed secret group per rule.** Gitleaks reports `secretGroup` when set, otherwise the first non-empty
   capture group. The engine reports one fixed group. The converter uses group 1 when it always takes part in a
   match (it opens at the top level, is not repeated, and there is no top-level `|`), otherwise the whole match.
   Five rules therefore report, mask and measure entropy on the **whole match**:
   - `atlassian-api-token` (its two alternatives each have their own group; entropy 3.5 is measured on the whole
     match, so it filters less);
   - `curl-auth-header` (eight groups across the header forms; the whole `curl … -H "…"` command is reported);
   - `jwt-base64` (34 named groups for the JWT header fields; Gitleaks would report a header fragment);
   - `kubernetes-secret-yaml` (two alternatives, `kind` before or after `data`);
   - `microsoft-teams-webhook` (its groups are repeated UUID fragments; Gitleaks would report a 5-character
     fragment, the whole URL is reported here).
   `sonar-api-token` keeps `secretGroup = 2`.

### Allowlists

3. **Allowlist targets.** `regexTarget` (`secret`, `match`, `line`) is kept; every converted allowlist is `OR` (an
   `AND` allowlist needs a path, item 1, so none is converted). A rule's allowlists
   are folded into one allowlist. `kubernetes-secret-yaml` has two with different targets (`secret`: template and
   empty values; `match`: two YAML documents). Both now run against the **match**, which contains the secret, so a
   template value elsewhere in the match also allows it.
   A `line` target sees at most 1 KiB of the line on either side of the match (`LINE_REACH` in `src/scan.rs`),
   not the whole line: a line-target allowlist regex that needs text further away does not apply, so the
   candidate is reported where Gitleaks would allow it. This bounds the work on newline-free text (minified JSON,
   joined stream deltas).
4. **Global stopwords** (`014df517-39d1-4453-b7b3-9930c563627c`, `abcdefghijklmnopqrstuvwxyz`) are added to every
   rule's allowlist, checked case-insensitively against the secret, as in Gitleaks.
5. **Global allowlist regexes** (13) are applied to every rule's secret through `GLOBAL_ALLOW` in
   `src/gitleaks.rs`, translated as in item 7. As in Gitleaks, `(?i)^true|false|null$` is only partly anchored:
   a secret starting with `true`, containing `false` or ending with `null` is allowed. This is kept for parity.
6. **Inline `gitleaks:allow` comments are not honoured.** Gitleaks skips findings on a line that contains it; a
   prompt or tool result has no such convention.

### Regex dialect (Go RE2 → regex-automata)

7. Done by the converter for every pattern:
   - `\d`, `\w` → ASCII (`(?-u:\d)`, `(?-u:\w)`); `\s` → `(?-u:[\t\n\x0C\r ])`, which excludes `\v` as Go does.
     `\D`, `\W`, `\S` → negated ASCII sets that still match any non-ASCII character, as in Go.
   - `\b` → `(?-u:\b)` (ASCII, as in Go). `\B` (only in `curl-auth-header`) stays Unicode: regex-automata refuses
     ASCII `\B` on UTF-8 text. They differ only next to non-ASCII letters.
   - Positive classes made only of ASCII are compiled as `(?-u:[…])`. Under `(?i)` Go also folds `s` to `ſ`
     (U+017F) and `k` to the Kelvin sign (U+212A); these classes do not.
   - Class members are re-escaped (`[`, `&`, `-`, `~` and the other meta characters), so Go literals are never read
     as nested classes or set operators. POSIX classes such as `[[:alnum:]]` are kept.
   - `{` and `}` that are not a counted repetition are literals in Go and are escaped (`\{`, `\}`); a bare `]`
     outside a class is escaped too.
8. **Entropy boundary.** Gitleaks drops a candidate whose entropy is `<=` the minimum; the engine drops it when it
   is `<` the minimum, so a secret exactly at the minimum is reported here.
9. **Keywords** are matched per span (Gitleaks: per file fragment), case-insensitively, as a prefilter.

### Repeat caps

10. Every pattern must have a bounded maximum length (GUARDRAILS §1.1), so unbounded repeats (`*`, `+`, `{n,}`)
    are capped. Allowlist patterns keep their repeats (they only run on a candidate's secret, match or line). Caps:

    | Repeated atom | Cap |
    |---|---|
    | `{n,}` with `n` ≥ 64 (key and token bodies) | 8192 |
    | whitespace (`\s`, `[ \t]`, `[\r\n]`) | 64 |
    | an ASCII class or literal | 4096 |
    | any character (`.`) or a negated class | 256 (each copy compiles to several UTF-8 states) |

    A value longer than its cap is not matched. Rules changed:

    | Rule | Gitleaks | Here |
    |---|---|---|
    | `1password-service-account-token` | `[a-zA-Z0-9+/]{250,}` | `{250,8192}` |
    | `curl-auth-header` | `.*?` (3, one inside `{1,5}`) | `.{0,256}?` |
    | | `[a-z0-9+/]{8,}` (2), `[\w=~@.+/-]{8,}` (6) | `{8,4096}` |
    | | `[a-z]+` (2) | `{1,4096}` |
    | `curl-auth-user` | `.*` (3, one inside `{1,5}`) | `.{0,256}` |
    | | `[^"]{3,}`, `[^:"]{3,}`, `[^']{3,}`, `[^:']{3,}` (10) | `{3,256}` |
    | | `[\w$@.-]+`, `[\w${}@.-]+` | `{1,4096}` |
    | `facebook-page-access-token` | `[a-z0-9]{100,}` | `{100,8192}` |
    | `flyio-access-token` | `[a-zA-Z0-9+\/]{100,}` (2) | `{100,8192}` |
    | `freemius-secret-key` | `\s*` (2) | `{0,64}` |
    | `jwt` | `[a-zA-Z0-9]{17,}`, `[a-zA-Z0-9\/\\_-]{17,}` | `{17,4096}` |
    | | `[a-zA-Z0-9\/\\_-]{10,}` | `{10,4096}` |
    | `jwt-base64` | `[a-zA-Z0-9\/\\_+\-\r\n]{40,}` | `{40,4096}` |
    | `kubernetes-secret-yaml` | `[ \t]*` (6), `\s+` (4) | `{0,64}`, `{1,64}` |
    | | `[\w.-]+` (2), `[ \t\w"\|$:=,.-]+` (2) | `{1,4096}` |
    | | `[a-z0-9+/]{10,}` (2) | `{10,4096}` |
    | `microsoft-teams-webhook` | `[a-z0-9]+` | `{1,4096}` |
    | `nuget-config-password` | `\s*` (2) | `{0,64}` |
    | | `.{8,}` | `.{8,256}` |
    | `private-key` | `[\s\S-]{64,}?` | `{64,8192}?` (a PEM or PGP block over 8 KiB is not matched by this rule) |
    | `slack-app-token` | `[A-Z0-9]+`, `\d+`, `[a-z0-9]+` | `{1,4096}` |
    | `slack-bot-token` | `[a-zA-Z0-9-]*` | `{0,4096}` |
    | `slack-legacy-token` | `\d+` (3), `[a-fA-F\d]+` | `{1,4096}` |
    | `yandex-access-token` | `[A-Z0-9a-z_-]+` | `{1,4096}` |

## Tests

`definitions/secrets.gitleaks/fixtures.yaml` holds positive and negative cases taken from or shaped like the
Gitleaks rule tests (`cmd/generate/config/rules/*.go` at v8.30.1), across every family, including allowlisted
example keys, the global stopword, the path-dependent rules and the whole-match rules.
