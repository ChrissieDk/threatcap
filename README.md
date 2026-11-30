# Peregrinet

Peregrinet is a free, self-hosted developer security intelligence dashboard. It ingests vulnerability advisories and vendor incident feeds from public sources, normalizes and de-duplicates them, scores and ranks them, and tells you what matters for the technologies and dependencies **you** actually use, in the app and through outbound alerts.

No paid services are required. Everything runs on PostgreSQL, a .NET API and a Next.js frontend.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Monorepo layout](#monorepo-layout)
- [Setup](#prerequisites)
- [Configuration](#environment-variables)
- [Projects](#projects-dependency-matching) and [Alerts](#alerts)
- [Notifications](#notifications)
- [Severity and priority scoring](#severity-and-priority-scoring)
- [Data retention](#data-retention)
- [Deploying](#deploying-free-self-hosted) and [Security](#security)
- [API](#api)
- [Development and tests](#development-and-tests)
- [Data sources](#data-sources)
- [Roadmap](#roadmap)

## Features

- **Vulnerability explorer.** Browse, search and filter advisories (CVE, GHSA, RUSTSEC, Go, malicious-package `MAL-` entries and more) by severity, ecosystem, technology and known-exploited status, with a detail page per advisory showing affected packages, fixed versions, aliases, references and a timeline of events.
- **Priority ranking.** Every advisory gets a priority score combining CVSS, EPSS exploit probability and CISA KEV status, so the most urgent items rise to the top.
- **Act now.** A ranked list of the highest-priority issues in your stack over the last 7 days, including findings from your projects.
- **Overview dashboard.** Summary counts, a daily activity chart and your project findings at a glance.
- **Technology catalog and following.** Follow specific technologies or whole ecosystems; every feed (Act now, incidents, notifications, alerts) is scoped to what you follow.
- **Vendor incidents.** Outages and security incidents from public status pages (GitHub, npm, PyPI, Cloudflare, Docker), filtered to what you follow.
- **Projects.** Drop in `package.json`, lockfiles, `.csproj`, `go.mod`, SBOMs and more (or paste them) and see which advisories hit the exact versions you run, with the version to upgrade to. Backend and frontend projects are supported.
- **Always-current projects, without repository access.** A per-project token lets your CI push the lockfile (one `curl`, ready-made GitHub Actions and GitLab CI examples), so the dependency list updates itself and nothing needs read access to your code. See [Keeping projects up to date](#keeping-projects-up-to-date).
- **Organisations.** Share projects with a team: members see the same findings and triage decisions, and are alerted according to their own preferences. Admins invite by email and manage tokens.
- **Triage.** Mark a finding in a project as acknowledged, snoozed (7, 30 or 90 days) or ignored, with an optional note. Triaged findings drop out of the project counts, Act now, the notification bell and outbound alerts, stay listed under a "Triaged" section with who decided and why, and can be reopened. A snooze reopens itself when it expires. Findings export to CSV.
- **Outbound alerts.** Web Push, ntfy (phone), email and webhooks, with a guided one-click setup, idempotent delivery, batching or daily digests, and SSRF protection.
- **In-app notification bell.** A short, ranked list of what needs attention, shown with the reason it matters, that never nags twice about the same thing.
- **Accounts.** Email-and-password accounts with lockout, email verification, password reset, optional sign-in with GitHub, account deletion and HttpOnly sessions.
- **History for what you run.** Advisories from the last 90 days are always imported. Older ones are imported for every package a project depends on, so a project pinned to an old release is still matched against old CVEs, without storing the whole archive. Adding a project with new packages triggers a catch-up.

## How it works

```
 CISA KEV ─┐
 OSV.dev ──┼─► ingestion workers ─► normalize / de-dupe / score ─► PostgreSQL ─► .NET API ─► Next.js UI
 EPSS ─────┤                                                          │
 Status    │                                                          └─► alert dispatcher ─► push / ntfy / email / webhook
 pages ────┘
```

1. **Ingestion workers** poll each provider on an interval and upsert advisories keyed on a canonical ID, merging aliases (a CVE and its GHSA become one record).
2. **Scoring** computes the CVSS base score, applies EPSS and KEV, and stores a priority score.
3. **Matching** links advisories to technologies (by product/package) and to project dependencies (by ecosystem, package name and version range).
4. **Delivery** happens in two ways: the API serves the UI, and the alert dispatcher pushes matches to your channels.
5. **Retention** prunes stale data daily.

The browser only ever talks to the Next.js server on its own origin. That server attaches the API key and forwards the session cookie, so the API key never reaches the browser.

## Monorepo layout

- `web/`: Next.js 16 frontend (React, TypeScript, Tailwind, shadcn/ui; pnpm)
- `api/`: .NET 8 backend
  - `api/src/Threatwatch.Core`: entities, EF Core `ThreatwatchDbContext` and migrations, query and domain services (alerts, projects, notifications, scoring)
  - `api/src/Threatwatch.Ingestion`: providers (CISA KEV, OSV, EPSS, status pages), the alert dispatcher and background workers (ingestion, severity repair, retention)
  - `api/src/Threatwatch.Api`: ASP.NET Core Web API (controllers, auth, OpenAPI)
  - `api/tests/Threatwatch.Tests`: xUnit tests (EF Core InMemory)
- `docker-compose.yml`: PostgreSQL 17 and Mailpit (local mail catcher)

## Prerequisites

- Node.js 20+ and pnpm
- .NET 8 SDK
- PostgreSQL 15+ — or Docker (a `docker-compose.yml` with PostgreSQL 17 is included)

## Setup

1. **Start PostgreSQL** (or use an existing instance):

   ```sh
   docker compose up -d
   ```

   Or create the database manually:

   ```sh
   psql -U postgres -c "CREATE USER threatwatch WITH PASSWORD 'threatwatch';"
   psql -U postgres -c "CREATE DATABASE threatwatch OWNER threatwatch;"
   ```

2. **Create a local API key** (gitignored; the API will not start without it):

   ```sh
   KEY=$(openssl rand -base64 32)
   mkdir -p api/src/Threatwatch.Api
   printf '{\n  "Auth": { "ApiKey": "%s" }\n}\n' "$KEY" > api/src/Threatwatch.Api/appsettings.Development.local.json
   printf 'API_URL=http://localhost:5080\nAPI_KEY=%s\n' "$KEY" > web/.env.local
   ```

3. **Run the EF Core migration**:

   ```sh
   cd api && dotnet ef database update --project src/Threatwatch.Core --startup-project src/Threatwatch.Api
   ```

4. **Run the API**:

   ```sh
   cd api && dotnet run --project src/Threatwatch.Api
   ```

   The API listens on http://localhost:5080. On startup it seeds the technology catalog and the ingestion worker begins syncing CISA KEV and OSV advisories modified in the last 90 days. Every `/api/v1` route requires the API key. Signed-in user routes also require a session cookie.

5. **Run the frontend and create an account**:

   ```sh
   cd web && pnpm dev
   ```

   The frontend is served on http://localhost:3000. Open http://localhost:3000/register and create an account. Browser calls stay on that origin; the Next.js server attaches `API_KEY` and forwards the session cookie. Passwords must be 12–128 characters and include uppercase, lowercase, a number, and a symbol. Email addresses are checked for shape at sign-up; verify yours from Preferences to enable email alerts (requires SMTP).

## Environment variables

| Variable | Where | Description |
|---|---|---|
| `ConnectionStrings__DefaultConnection` | api | PostgreSQL connection string (env-var override for `ConnectionStrings:DefaultConnection`; a local default is in `appsettings.json`) |
| `Auth__ApiKey` | api | Required. Bearer token for every `/api/v1` route. Locally this lives in `api/src/Threatwatch.Api/appsettings.Development.local.json` (gitignored). At least 16 characters. |
| `Ingestion__AutoStart` | api | Optional (default `true`). Start syncing feeds on boot. Set `false` to stay idle until a signed-in user triggers a sync. |
| `Ingestion__PollSeconds` | api | Optional (default `30`). How often the worker checks for due providers. |
| `Osv__FullHistory` | api | Optional (default `true`). Besides the last `Osv__RetentionDays`, import older advisories for packages that projects use. The database holds the recent window plus that history, never the whole archive. Adding packages triggers another catch-up pass, at most every `Osv__HistoryRefreshHours` (default 6). Set `false` to keep only the recent window. |
| `Osv__WorkDir` | api | Where OSV archives (several hundred MB each) are unpacked. The production compose file points it at a disk volume instead of RAM-backed `/tmp`; a download is skipped when less than twice its size is free. |
| `GitHub__ClientId`, `GitHub__ClientSecret` | api | Optional. Enables "Continue with GitHub" (see [Accounts](#accounts)). |
| `OSV_BACKFILL_DIR` | api | Optional. Directory of extracted OSV JSON files to import on startup. The worker already pulls advisories modified in the last 90 days from the public GCS bucket. |
| `API_URL` | web | Optional server-side base URL of the API (default: `http://localhost:5080`). Not exposed to the browser. |
| `API_KEY` | web | Required server-side copy of `Auth__ApiKey`, in `web/.env.local` (gitignored). The browser calls same-origin `/api/v1/*`, and Next.js attaches this key. |

Accounts use ASP.NET Core Identity. Passwords are hashed with Identity's PBKDF2 hasher and are not stored. The browser keeps an HttpOnly `threatwatch.session` cookie (SameSite=Lax, 7-day sliding session). Five failed sign-ins lock the account for 15 minutes. Data-protection keys for the cookie are written to `api/src/Threatwatch.Api/data-protection-keys/` and are gitignored.

### Accounts

- **Password reset.** Needs SMTP. "Forgot your password?" appears on the sign-in page when email is configured. The emailed link is single-use and expires within 24 hours; using it also verifies the address and clears any lockout. Changing a password signs out other sessions within 30 minutes and sends a notice.
- **Sign in with GitHub.** Create an OAuth app at <https://github.com/settings/developers> with the callback URL `https://<your domain>/api/v1/auth/github/callback`, then set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`. Only the profile and the verified primary email are requested; there is no repository access. The account is matched by GitHub id, then by verified email. If a password-only account already exists for that email but was never verified, GitHub sign-in verifies it and removes its password, so nobody can pre-register someone else's address. New accounts through GitHub follow the same rules as sign-up: they are refused while sign-up is closed or needs an invite code.
- **Deleting an account.** **Account** has change-password and a delete button (password required). It removes the account, personal projects, follows, alert channels and memberships; see [Organisations](#organisations) for what happens to teams.

## Projects (dependency matching)

Under **Projects**, drop in your dependency files and Threatwatch lists the known vulnerabilities that affect the **exact versions you use**, with the version to upgrade to. New advisories that hit a project also trigger your alerts (even for packages you do not follow), and an alert names the project, the package version and the fix.

Supported files: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (npm); `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` (PyPI); `*.csproj`, `Directory.Packages.props`, `packages.config` (NuGet); `go.mod`; `Cargo.toml`, `Cargo.lock`; `pom.xml` (Maven); and CycloneDX or SPDX JSON SBOMs, which cover any of those ecosystems. You can also paste a file's contents instead of uploading it. A project can combine several files, for example a frontend `package.json` plus its lockfile and a backend `.csproj`. Adding a file with an existing name replaces it.

- **Exact vs declared versions.** A lockfile (or a pinned version) gives an exact result. A manifest alone only gives a range such as `^4.17.0`; Threatwatch checks its lowest version and marks the result as approximate.
- **How matching works.** Versions are compared with each ecosystem's ordering (semver, NuGet, simplified PEP 440, approximated Maven) against the OSV affected ranges stored for each advisory. Advisories whose ranges are only git commits, and dependencies without a version, cannot be checked and are counted as "version unknown".
- **Privacy and safety.** Only the dependency names and versions are stored; the files themselves are discarded. Uploads are capped (10 files, 5 MB each, 20 personal projects per user, 50 per organisation), XML is parsed with DTDs disabled, and projects are only visible to their creator and, for team projects, the members of the organisation.

### Keeping projects up to date

Most people will not give a third-party service read access to their repositories, and they should not have to. Peregrinet works the other way round: **your CI pushes the dependency file to a token that can do exactly one thing, replace one project's dependency list.**

1. Create a project with **Connect CI** (or open an existing one) and create a token. It is shown once; only its SHA-256 hash is stored. Up to 10 active tokens per project, revocable at any time.
2. Store the token as a CI secret named `PEREGRINET_TOKEN` and add the example from the project page:

   ```sh
   curl -fsS -X PUT "https://peregrinet.com/api/ingest?source=github-actions&fail_on=high" \
     -H "Authorization: Bearer $PEREGRINET_TOKEN" \
     -F files=@package-lock.json -F files=@backend/requirements.txt
   ```

3. Run it when a lockfile changes (the examples use a `paths:` filter). New advisories are matched against the stored list automatically, so there is no need to push on a schedule.

Details:

| | |
|---|---|
| Endpoint | `PUT /api/ingest` on the web origin. `POST` works too. No cookie or API key: the project token is the credential. |
| Body | Multipart form with one or more `files` (shown above), **or** JSON `{"files":[{"name","content"}],"replace":true,"source":"ci"}`, **or** one raw file with `?name=package-lock.json`. |
| `replace` | Default `true`: the pushed files become the whole project, so a lockfile deleted from the repository also disappears here. Pass `replace=false` to merge by file name instead. |
| `source` | Free-text label (branch, CI system) shown on the project as "synced from …". |
| `fail_on` | `critical`, `high` or `exploited`. The data is stored either way, but the response is **422** when the project has such an open finding, so `curl -f` fails the build. |
| Response | `{ id, name, dependencyCount, findingCount, criticalCount, highCount, knownExploitedCount, warnings }` |
| Limits | 12 MB per request, 5 MB per file, 30 requests per minute per client. |
| SBOMs | For languages without a parser here, generate a CycloneDX or SPDX SBOM (for example with `syft`) and push that. |

What the server learns: package names, versions and whether each is direct or dev. What it discards: the file itself, including any registry URLs or integrity hashes inside it.

### Organisations

Under **Organisations**, create a team and share projects with it from the project page (or when creating one). Roles:

| | Member | Admin | Owner |
|---|---|---|---|
| See, update and triage shared projects | yes | yes | yes |
| Delete or move a project, manage its tokens | creator only | yes | yes |
| Invite members, revoke invitations, rename | | yes | yes |
| Make admins, change roles, delete the organisation | | | yes |

Invitations are emailed (and shown as a copyable link if SMTP is not configured). The link carries a random secret, works for 7 days, and can only be accepted by an account with the invited address. An organisation holds up to 25 members. Everyone in an organisation gets alerts and notifications for its projects according to their own channels and rules. If an owner deletes their account, ownership passes to the longest-standing admin or member; if they were alone, the organisation is deleted. A member who leaves keeps nothing: projects they created for the team stay with it.

## Alerts

New users land on **Preferences** after registering, where a three-step setup asks what they follow, how urgent alerts should be (*Only urgent*, *Balanced* or *Everything*, with a custom editor underneath), and where to receive them. A banner nudges anyone who has not connected a channel yet. Alerts only cover technologies the user follows, and a channel never receives items published before its rules were created.

| Channel | Setup for the user | Needs from the operator |
|---|---|---|
| This browser (Web Push) | One click on **Enable**, then accept the browser prompt. Works on desktop and Android; on iOS the site must be added to the home screen first. | Nothing. VAPID keys are generated on first run and stored encrypted in the database. Browsers require https (localhost is fine). |
| Phone (ntfy) | One click on **Set up**, then scan a QR code with the free ntfy app. The server generates a random secret topic. | Nothing (defaults to ntfy.sh). Set `Alerts__NtfyServerUrl` to use your own server. |
| Email | **Verify email**, then **Email me**. | SMTP (`Smtp__*`). Hidden until configured. |
| Webhook / custom ntfy URL | Under **Advanced**. Slack, Discord, Mattermost or any JSON endpoint. | Nothing. |

**Email verification.** With SMTP configured, registration sends a confirmation link (valid 24 hours, built on ASP.NET Identity tokens). Sign-in is never blocked; verification only gates the email channel, so nobody can make the server mail an address they do not own. Users can request a new link from Preferences (limited to one per minute).

**Security.** Destination URLs and push keys are encrypted at rest with ASP.NET Data Protection and never returned by the API (the ntfy topic is shown again only to its owner, for setup). Outbound calls require https, refuse private, loopback and link-local addresses (re-checked at connect time against DNS rebinding), do not follow redirects, and ignore system proxies. Push subscription endpoints get the same checks. A channel that fails eight times in a row, or whose browser subscription was revoked, is disabled. For a self-hosted ntfy on a trusted network, set `Alerts__AllowPrivateTargets=true`.

| Variable | Description |
|---|---|
| `Alerts__WebBaseUrl` | Public URL of the web app, used for links in alerts and verification emails (default `http://localhost:3000`). |
| `Alerts__NtfyServerUrl` | ntfy server for one-click phone alerts (default `https://ntfy.sh`). |
| `Alerts__PushSubject` | Contact for push services, a `mailto:` or `https:` URL. Defaults to `Alerts__WebBaseUrl` when that is https. Set this in production. |
| `Alerts__AllowPrivateTargets` | Allow http and private-network targets (default `false`). |
| `Alerts__PollSeconds` | How often to look for new matches (default `60`). |
| `Smtp__Host`, `Smtp__Port`, `Smtp__Security`, `Smtp__Username`, `Smtp__Password`, `Smtp__From`, `Smtp__FromName` | SMTP settings. `Smtp__Security` is `StartTls` (default), `Ssl` or `None` (e.g. Mailpit locally). |

**Trying email locally.** `docker compose up -d` also starts Mailpit. Add `"Smtp": { "Host": "localhost", "Port": 1025, "Security": "None", "From": "alerts@threatwatch.local" }` to `appsettings.Development.local.json`, restart the API, and read every message at http://localhost:8025.

**Real email.** Point `Smtp__*` at any SMTP server. For a real product use a transactional provider (Resend, Postmark, Amazon SES, Brevo and similar all offer SMTP and a free tier), not a personal mailbox. Gmail with an app password works for trying things out but is rate limited and may be flagged.

**Deliverability for your own domain.** Mail from `peregrinet.com` only reaches inboxes if the domain proves it is allowed to send. Add the records your provider shows you:

| Record | Purpose |
|---|---|
| SPF (`TXT` on the domain) | Lists the servers allowed to send, usually `v=spf1 include:<provider> ~all`. |
| DKIM (`TXT` or `CNAME`, provider-specific) | A signature the provider adds to each message. |
| DMARC (`TXT` on `_dmarc`) | Start with `v=DMARC1; p=none; rua=mailto:<you>` to collect reports, then tighten to `quarantine`. |

Set `SMTP_FROM` to an address on that domain, for example `alerts@peregrinet.com`, and `SMTP_FROM_NAME`. Then check the setup from **Preferences**: verify your own address, add the email channel and press the test button.

**What is emailed.** Address verification, password reset and a notice when a password changes, organisation invitations, and alerts (instant or a daily digest, per your rules). Every message is a multipart HTML and plain-text email; HTML is generated from encoded values only and links are limited to http(s).

Apply pending migrations with `dotnet ef database update` before starting the API.

## Pages

| Page | What it shows |
|---|---|
| Overview | Summary counts, daily activity and project findings |
| Act now | Highest-priority vulnerabilities in your stack over the last 7 days |
| Vulnerabilities | Searchable, filterable explorer (including "High and above") plus a detail page per advisory |
| Incidents | Vendor outages and security incidents for the technologies you follow (last 30 days; unresolved ones always shown) |
| Technologies / Following | The catalog, and what you follow |
| Projects | Your dependency files and the advisories that hit your exact versions; project tokens and CI examples for keeping them current |
| Organisations | Teams, members, invitations and roles |
| Preferences | Alert rules and channels, email verification |
| Account | Change password, delete account |

## Notifications

The bell in the header is derived at read time from your follows, your alert rules and your projects, so there is nothing to clear and no backlog to build up.

- **What qualifies.** A version-checked hit on one of your projects always qualifies and says why (for example "Affects my-app: lodash 4.17.20 (fixed in 4.17.21)"). Otherwise an item must belong to a technology you follow and pass your alert rules (default: High and above, or known-exploited). Follows of a whole ecosystem only count for known-exploited or Critical items.
- **Ranking and cap.** Items are ranked by known-exploited, project match, severity, then recency, and the bell shows the top 10 with a "Top N of M" footer linking to Act now and Preferences.
- **Read state.** Opening the bell marks everything seen. Items that were new when you opened it keep a blue dot until you close it, and the badge caps at "9+".

## Severity and priority scoring

- **CVSS.** CVSS v3.0 and v3.1 base scores are calculated exactly from the vector string (including the 3.1 round-up rule). CVSS v4.0 is scored with a port of FIRST's reference algorithm (MacroVector lookup plus severity distance). When an advisory carries both, v3 is preferred. Severity bands are Critical (9.0+), High (7.0+), Medium (4.0+), Low and None.
- **Fallbacks.** If an advisory has no usable v3 vector, a plain numeric score is used, then the label from the source (for example GitHub's `database_specific.severity`). An advisory whose only rating is an incomplete v4 vector and has no label stays **Unknown**. NVD can fill in a missing score later (see below).
- **Priority score.** `base x (1 + EPSS) x (2 if known-exploited)`, where `base` is the CVSS score, else the midpoint of the severity band, else 7.0 for a known-exploited advisory with no rating. Advisories are sorted by this score in Act now.
- **Repair.** Earlier versions stored the CVSS version number as the score, so nothing ever reached High. One-time repairs run at API start before ingestion: `repair.severity.v1` rescored v3 rows from their vectors, and `repair.severity.v2` scores v4 rows from their vectors (v1 used to clear them). Both recompute priorities.

**NVD enrichment.** Advisories that arrive without a CVSS score, such as CVEs first seen through CISA KEV, are looked up on the NVD API (one request per CVE, paced to NVD's public rate limit) and rated from NVD's v3.1, v3.0 or v4.0 score. NVD never overwrites an existing score. A rotating cursor works through candidates newest to oldest, so CVEs NVD has not analysed yet cannot starve the rest.

| Variable | Default | Description |
|---|---|---|
| `Nvd__Enabled` | `true` | Turn NVD enrichment off. |
| `Nvd__IntervalMinutes` | `30` | Minutes between passes. |
| `Nvd__MaxPerRun` | `10` | CVEs looked up per pass (about 70 seconds without a key; providers run one after another, so keep passes short). |
| `Nvd__LookbackDays` | `30` | Only advisories modified within this window are considered. |
| `Nvd__ApiKey` | none | Optional free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key); raises the limit from 5 to 50 requests per 30 seconds. |

## Data retention

Ingestion only limits what each sync reads, so a `RetentionService` prunes stored data once a day. It starts in **dry-run mode**: it logs what it would remove and deletes nothing until you set `Retention__DryRun=false`.

| Rule | Default | Notes |
|---|---|---|
| Stale advisories | 180 days since last modification | Applies to malicious-package reports and to reviewed advisories alike, unless `Retention__PruneReviewedAdvisories=false`. Known-exploited advisories and advisories affecting a package in any project are always kept; a project that starts using a package gets its old advisories back from the OSV history pass. Keep this above `Osv__RetentionDays` so pruned items are not re-imported. |
| Withdrawn advisories | 30 days since last modification | Removed even if otherwise protected. |
| Events | 90 days | Update, fix-available and severity-change events. First-seen and known-exploited events are kept. |
| Resolved incidents | 180 days after resolution | Open incidents are never removed. |
| Alert deliveries | 30 days | Handled by the alert dispatcher. |

Deleting an advisory also removes its packages, aliases, references and events.

| Variable | Default | Description |
|---|---|---|
| `Retention__Enabled` | `true` | Turn the worker off entirely. |
| `Retention__DryRun` | `true` | Log only; set `false` to actually delete. |
| `Retention__AdvisoryDays` | `180` | Stale advisory limit. |
| `Retention__PruneReviewedAdvisories` | `true` | Also prune stale reviewed advisories that affect no project package. Set `false` to prune malicious-package reports only. |
| `Retention__WithdrawnDays` | `30` | Withdrawn advisory limit. |
| `Retention__EventDays` | `90` | Event limit. |
| `Retention__ResolvedIncidentDays` | `180` | Resolved incident limit. |
| `Retention__IntervalHours` | `24` | How often it runs. |
| `Osv__RetentionDays` | `90` | How far back each OSV sync reads. |

## API

In the Development environment the OpenAPI document is at http://localhost:5080/openapi/v1.json, with a Swagger UI at http://localhost:5080/openapi. Every route requires the API key as a bearer token; signed-in routes also need the session cookie.

| Area | Routes under `/api/v1` |
|---|---|
| Auth | `auth/register`, `auth/login`, `auth/logout`, `auth/me`, `auth/registration`, `auth/verify-email/send`, `auth/verify-email/confirm`, `auth/forgot-password`, `auth/reset-password`, `auth/change-password`, `auth/account` (DELETE), `auth/github/start`, `auth/github/callback` |
| Vulnerabilities | `vulnerabilities`, `vulnerabilities/{id}` |
| Dashboard | `dashboard/summary`, `dashboard/daily`, `dashboard/act-now` |
| Incidents | `incidents` |
| Technologies and follows | `technologies`, `technologies/{slug}`, `follows` (GET, POST, `POST/DELETE follows/{slug}`) |
| Projects | `projects`, `projects/overview`, `projects/supported-files`, `projects/{id}` (GET, DELETE), `projects/{id}/files` (PUT), `projects/{id}/organization` (PUT), `projects/{id}/tokens` (GET, POST), `projects/{id}/tokens/{tokenId}` (DELETE), `projects/{id}/findings/{vulnerabilityId}/triage` (PUT, DELETE) |
| Organisations | `organizations` (GET, POST), `organizations/{id}` (GET, PUT, DELETE), `organizations/{id}/invites` (POST), `organizations/{id}/invites/{inviteId}` (DELETE), `organizations/{id}/members/{userId}` (PUT, DELETE), `organizations/invites/{token}` (GET), `organizations/invites/accept` (POST) |
| CI push | `ingest` (PUT or POST; project token in `X-Project-Token`, no session). Reached publicly as `/api/ingest` with `Authorization: Bearer pgn_…`. |
| Alerts | `alerts`, `alerts/preferences`, `alerts/channels` (+ `push`, `{id}`, `{id}/setup`, `{id}/test`) |
| Notifications | `notifications`, `notifications/read` |
| Ingestion and health | `ingestion/sync` (GET, POST), `health/providers` |
| Stats | `stats/public` (landing-page lifetime counter and recent incident titles; API key only, no session) |

## Deploying (free, self-hosted)

The production stack is `docker-compose.prod.yml`: Postgres, the API, the web app and Caddy. Caddy is the only service that publishes ports (80 and 443); it fetches and renews a Let's Encrypt certificate automatically. It fits an always-free VM (for example Oracle Cloud Always Free ARM). Any DNS provider works, since only an A record is needed.

### Checklist

1. **VM.** Create a VM with a reserved public IP (Ubuntu 24.04 or Oracle Linux 9; both work), install Docker, enable automatic security updates, allow SSH only with keys (`PasswordAuthentication no`, `PermitRootLogin no`), and open only ports 22, 80 and 443 (in the cloud security list and the host firewall). Consider `fail2ban` for SSH. Oracle Cloud's free ARM machines are sometimes out of capacity; retry later or start with 1 OCPU and 6 GB.

   On **Oracle Linux 9** (log in as `opc`):

   ```sh
   sudo dnf -y update && sudo dnf -y install dnf-automatic git
   sudo sed -i 's/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
   sudo systemctl enable --now dnf-automatic.timer

   sudo firewall-cmd --permanent --add-service=http --add-service=https --add-port=443/udp
   sudo firewall-cmd --reload

   sudo dnf -y install dnf-plugins-core
   sudo dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
   sudo dnf -y install docker-ce docker-ce-cli containerd.io docker-compose-plugin
   sudo systemctl enable --now docker && sudo usermod -aG docker opc   # log out and back in afterwards
   ```

   On Ubuntu, use `apt`, `unattended-upgrades` and `ufw` instead, and the `ubuntu` user.
2. **DNS.** Add an `A` record for your domain (for example `peregrinet.com`) pointing to the VM's IP, and one for `www` if you want the redirect to the main address. Remove any `AAAA` record or point it at the VM. If the DNS is on Cloudflare, set the records to **DNS only** (grey cloud); see the note below on proxying. Check with `dig +short peregrinet.com` before the first start, since certificates cannot be issued until the name resolves to the server.
3. **Code.** `git clone` the repository onto the VM.
4. **Configure.** `cp .env.production.example .env`, set `DOMAIN` and `CONTACT_EMAIL`, fill in the secrets (`openssl rand -base64 32` for `POSTGRES_PASSWORD` and `API_KEY`), and `chmod 600 .env`.
5. **Start.** `docker compose -f docker-compose.prod.yml up -d --build`, then `docker compose -f docker-compose.prod.yml logs -f` until Caddy has a certificate and the API finishes its first sync. The API applies migrations on start (`Database__MigrateOnStartup`).
6. **First account.** Sign-up is closed by default. Set `REGISTRATION_OPEN=true` (optionally with `INVITE_CODE=...`) in `.env`, run the `up -d` command again, register, then set it back to `false` (or keep the invite code) and run `up -d` once more.
7. **Retention.** Find the "Retention dry run" line in the API log. When the numbers look right, set `RETENTION_DRY_RUN=false` in `.env` and run `up -d`.
8. **Backups.** Schedule `deploy/backup.sh` with cron. It writes an encrypted `pg_dump` plus the Data Protection keys (without the keys, sessions and encrypted alert channels cannot be recovered) and copies them off the server with rclone if configured. Test a restore once.
9. **Optional.** `SMTP_*` for email verification and alerts, and a free `NVD_API_KEY` for faster severity enrichment.

To update later: `git pull`, then `docker compose -f docker-compose.prod.yml up -d --build`.

**Cloudflare in front.** Cloudflare's free plan adds DDoS protection and a WAF, but if you turn the proxy on (orange cloud) every request reaches Caddy from a Cloudflare address, so the per-client rate limits would see Cloudflare instead of the visitor. Before enabling it, change the Caddyfile to trust Cloudflare's published address ranges (`trusted_proxies`) and forward `CF-Connecting-IP` as the client address. Until then, leave the records on DNS only.

## Security

What is in place, and what to know before you rely on it.

- **Network.** Only Caddy publishes ports (80 and 443). The API and database are reachable only on the internal Docker network. Containers run as non-root, read-only, with all capabilities dropped and `no-new-privileges`. Container logs rotate, so they cannot fill the disk.
- **Transport and headers.** Automatic HTTPS, HSTS (preload), a strict Content-Security-Policy (`frame-ancestors 'none'`, `object-src 'none'`, same-origin only), `nosniff`, referrer, permissions, cross-origin opener and resource policies, no `Server` or `X-Powered-By` banners. Caddy cuts off slow connections and caps request bodies at 12 MB.
- **Authentication.** Passwords are 12 to 128 characters with all four character classes, hashed with PBKDF2. Five failed sign-ins lock an account for 15 minutes, and unknown accounts cost the same time as known ones. Sessions are HttpOnly, Secure, SameSite=Lax cookies. Sign-up is closed by default and can require an invite code.
- **API protection.** Every `/api` route needs the API key, which only the Next.js server holds, and signed-in routes need a session. Every state-changing route also needs a custom request header (CSRF defence on top of SameSite) and is rate limited, as is the whole API (300 requests a minute per client). Clients are keyed on the address Caddy forwards, IPv6 clients on their /64 so rotating addresses does not dodge the limit, and server-rendered pages pass the visitor's address on so one visitor cannot exhaust everyone's allowance.
- **No leaked details.** Production errors return a generic message with no stack trace. Swagger is development-only. Login and failure responses do not say which part was wrong. Outbound request URLs (which can contain webhook and ntfy secrets) are not written to the logs. Webhook and ntfy secrets and push keys are encrypted at rest and never returned by the API.
- **Input and output.** Uploaded dependency files are size-capped and parsed with XML DTDs disabled, and only dependency names and versions are stored. Outbound alert calls are protected against SSRF (https only, private and link-local targets refused and re-checked at connect time, no redirects). Every external link is limited to http(s).
- **Supply chain.** CI runs tests, type-check, lint and dependency audits, Dependabot opens weekly update PRs, and `api/Directory.Build.props` pins patched versions of transitive packages.

Known limitations:

- The Content-Security-Policy allows inline scripts (`'unsafe-inline'`) because Next.js emits inline bootstrap scripts; replacing it with nonces is a future change.
- Sign-up says when an email is already registered, which lets someone check whether an address has an account. That only works while sign-up is open; keep it closed or invite-only if that matters to you.
- Password reset needs SMTP. Without it a user who forgets their password needs the operator to reset it.
- A project token is a bearer secret: anyone holding it can replace that project's dependency list (and so hide a vulnerable package). It cannot read anything. Keep it in CI secrets, revoke on suspicion.
- Rate limits are held in memory, so they reset when the API restarts and apply per API instance.

To report a vulnerability, contact the address in `CONTACT_EMAIL`.

| Variable | Description |
|---|---|
| `Auth__RegistrationOpen` | Allow new accounts (default `true`; the production compose file defaults to `false`). |
| `Auth__InviteCode` | If set, sign-up requires this code. |
| `Database__MigrateOnStartup` | Apply EF migrations when the API starts (default `false`). |
| `Cors__Origin` | Public web origin (default `http://localhost:3000`). |

## Development and tests

```sh
cd api && dotnet test          # xUnit, EF Core InMemory
cd web && pnpm test            # vitest
cd web && pnpm exec tsc --noEmit && pnpm lint
```

Add a migration with `dotnet ef migrations add <Name> --project src/Threatwatch.Core --startup-project src/Threatwatch.Api` (run from `api/`). Apply pending migrations before starting the API, or pages that need new tables will fail to load.

## Data sources

- [NVD](https://nvd.nist.gov/developers/vulnerabilities) (CVE API 2.0): fills in the CVSS score for recent CVEs that arrived unrated (for example first seen via CISA KEV). Free, no key needed; see below.
- [OSV.dev](https://osv.dev/): open vulnerability database. Each sync reads advisories modified in the last 90 days (configurable).
- [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): vulnerabilities known to be actively exploited in the wild.
- [EPSS](https://www.first.org/epss/): daily exploit-probability scores from FIRST.
- Public [Atlassian Statuspage](https://www.atlassian.com/software/statuspage) JSON (`/api/v2/incidents.json`) for GitHub, npm, PyPI, Cloudflare and Docker. No API key. AWS Health and NuGet are omitted because they have no equivalent free public feed.

## Roadmap

Implemented: ingestion (KEV, OSV with history for tracked packages, EPSS, NVD enrichment, status pages), CVSS v3 and v4 scoring, scoring and prioritisation, accounts with password reset and GitHub sign-in, follows, project dependency matching, CI push with project tokens, organisations, outbound alerts, notifications, retention.

Not implemented yet:

- Billing, plans and usage limits per organisation
- VEX export, PDF reports and EU Cyber Resilience Act reporting aids
- A "no push for N days" warning for CI-synced projects
- GitHub Advisory enrichment
