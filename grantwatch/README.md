# grantwatch

grantwatch checks India's **Ministry of Culture** and **Ministry of Education** websites every hour for newly published grant releases. Alerts go to Slack (with a `/grants` command), Telegram, or the terminal. It runs on **Vercel** or on any machine, is written in Go with no third-party dependencies, and the CLI is a static binary of about 8 MB.

```
 watchers (1 per ministry page) ──► analysts (optional, Claude reads the PDF) ──► notifier
                                                                                    ├─ Slack app / webhook
                                                                                    ├─ Telegram
                                                                                    └─ Redis or file log (powers /grants)
```

## Why the sites seemed to block it, and the fix

Many Indian government websites are **geo-fenced**: they silently drop traffic from outside India. To a monitor running abroad, that looks exactly like a block. Vercel runs functions in Washington, D.C. (`iad1`) by default, so an unconfigured deployment would see nothing but timeouts.

grantwatch fixes this, and the related access problems, as follows:

| Problem | Fix |
|---|---|
| Geo-fencing (timeouts from abroad) | `vercel.json` pins the functions to **Mumbai (`bom1`)**. Self-hosted, run it from any Indian network. |
| gov.in servers that omit an intermediate TLS certificate, or send one from an unrelated chain (browsers cope, most HTTP clients fail) | grantwatch downloads the right intermediate from the certificate's AIA URL, as browsers do, and still fully verifies the chain and hostname. |
| Firewall rules that reject clients not shaped like a browser | An honest crawler-style user agent: `Mozilla/5.0 (compatible; grantwatch/2.0; …)`. Set `contact` in the config so site admins can reach you. |
| www vs non-www hosts, or one host down | `fallback_urls` per source |
| Not knowing *why* a source fails | `-diagnose` (CLI) or `/api/status?diagnose=1` (Vercel) labels each failure and gives the remedy. The labels are: timeout, dns_failure, refused, reset, tls_*, forbidden, bot_challenge, rate_limited, not_found, js_rendered, no_links, robots. |

grantwatch also **obeys robots.txt**, checked once a day. If a site disallows a page, grantwatch stops polling it and tells you. It does not solve CAPTCHAs, rotate proxies, or disguise itself as a browser. If a site still blocks it from an Indian network, that is a deliberate decision. In that case, write to the site's Web Information Manager (named in every gov.in footer) to ask for access, and rely on the PIB feed for that ministry meanwhile.

## What it watches

| Source | Page | What appears there |
|---|---|---|
| `culture-press-releases` | culture.gov.in/press-release | Ministry of Culture press releases |
| `culture-orders-notices` | culture.gov.in/archive/orders-notices | Orders, notices and circulars |
| `culture-cfpg`, `culture-repertory-grant`, `culture-museum-grant`, `culture-building-grant` | The scheme pages on culture.gov.in | Lists of approved cases, meeting notices, and sanction or release documents for each grant scheme |
| `moe-pm-poshan-pab-main` | pmposhan.education.gov.in, PAB page | PM POSHAN Programme Approval Board (PAB) letters and formats, and the year pages offered in its "PAB PM POSHAN Minutes" menu |
| `moe-pm-poshan-pab-2026-27` and the four years before it, back to `-2022-23` | The year pages of that menu, such as `PAB 2026-2027.html` | Every document for that year: the minutes for each State and UT, D.O. letters, AWP&B formats and rescheduling letters |
| `pib-english-releases` | PIB's English press-release RSS feed | Every ministry's releases, filtered to culture and education |

The government sites changed in 2026. The Ministry of Culture moved from indiaculture.gov.in, which no longer accepts connections, to culture.gov.in. The Ministry of Education rebuilt education.gov.in as a JavaScript app, and dsel.education.gov.in now serves the UDISE+ app. grantwatch reads the HTML a server sends, not pages a browser builds with JavaScript, so those Education pages cannot be watched, and `-diagnose` labels such pages `js_rendered`. Ministry of Education announcements still arrive through the PIB feed. If you find another Education listing page that works without JavaScript, add it to `core/config.json`.

The PM POSHAN sources use `match_all`, so every new file alerts, not only keyword matches. When the ministry adds a new year to the "PAB PM POSHAN Minutes" menu (2027-28, say), `moe-pm-poshan-pab-main` alerts with a link titled "PAB 2027 2028". Add that page as a new source, copying the 2026-27 entry, and redeploy. Its first run records the documents already there, and later ones alert. The 2009-10 to 2015-16 year pages are archives that no longer change, so they are not watched.

### What an alert contains

Each new document is listed with its title, its public link on the ministry's site, and, where the document allows, a one-line description read from the document itself. No API key or paid service is involved.

- **Web pages**, such as PIB releases: the page's own summary. If the site cuts that summary short, the sentence is completed from the page.
- **PDF orders and notices**: the "Subject:" line (also "Sub.:" or "विषय:"), with a trailing "– reg." removed.
- **Scanned PDFs** are images with no text in them, so they get no description and keep the ministry's title. Text from a badly scanned document that comes out garbled is left out rather than shown.

With `ANTHROPIC_API_KEY` set, Claude's summary and the amounts it extracts are shown instead.

## Deploy on Vercel

1. **Push this folder to a GitHub repo** and import it at vercel.com/new. If this folder sits inside the repo rather than at its top level, open **Settings → Build and Deployment** in Vercel and set **Root Directory** to the folder's name, so Vercel finds `go.mod` and `api/`. No other settings are needed: `vercel.json` selects the "Other" framework preset, Vercel builds the Go functions in `api/`, and it reads the Go version from `go.mod`. GitHub runs workflows only from `.github/workflows/` at the top level of the repo, so the hourly workflow must live there.
2. **Add storage.** In the project, open **Storage**, choose **Create Database**, select **Upstash Redis** (pick the region closest to Mumbai), and connect it to the project. This sets the Redis environment variables automatically. Vercel functions keep nothing on disk between runs, so state lives in Redis.
3. **Add environment variables** under Settings → Environment Variables (see `.env.example`). At minimum, add `CRON_SECRET`, a long random string such as the output of `openssl rand -hex 32`. Add the Slack variables after the Slack step below.
4. **Redeploy**, then test from Mumbai:
   ```bash
   curl -H "Authorization: Bearer $CRON_SECRET" "https://YOUR-PROJECT.vercel.app/api/status?diagnose=1"
   ```
   Every source should report `"status": "ok"` with a non-zero `links` count.
5. **Check the function time limit.** `vercel.json` asks for 300 seconds for `api/cron.go`, but Vercel's documented 300-second Hobby limit covers its Fluid compute runtimes, and Go is not one of them. Run `vercel inspect <your-deployment-url> --json` and check the `timeout` for `api/cron.go`. If it is below 300, or the deploy fails with a max-duration error, set that function's `maxDuration` in `vercel.json` to your limit and set `GRANTWATCH_RUN_BUDGET` to about 25 seconds less (`35s` for a 60-second limit). When less than 60 seconds of a run remain, PDF analysis is skipped and alerts go out without it.
6. **Schedule the hourly run.** Hobby plan cron jobs can only run once a day, so pick one option:
   - **Any plan (free):** use the included GitHub Actions workflow (`.github/workflows/grantwatch-hourly.yml`). In the GitHub repo, add the secrets `GRANTWATCH_URL` (`https://YOUR-PROJECT.vercel.app`) and `CRON_SECRET`. Note that GitHub pauses scheduled workflows in public repos after 60 days without commits; re-enable them from the Actions tab if that happens.
   - **Pro plan:** add `"crons": [{ "path": "/api/cron", "schedule": "7 * * * *" }]` to `vercel.json`. Vercel sends `CRON_SECRET` automatically.

The first run records what is already published and sends nothing. Alerts start with the next new document.

Each run saves its state only after its alerts have gone out. If Vercel stops a run part-way, nothing from that run is recorded, so the next run finds the same documents and alerts then. The GitHub Actions run also fails, and GitHub emails you, so repeated cut-off runs don't go unnoticed.

## Add it to Slack

In Slack, a "plugin" is a Slack app. This one posts new grant releases to a channel and adds a `/grants` command.

1. Go to <https://api.slack.com/apps> and choose **Create New App → From a manifest**. Pick your workspace and paste `slack-app-manifest.yaml`, with `YOUR-PROJECT` replaced by your Vercel domain.
2. Click **Install to Workspace** and approve.
3. Copy three values into Vercel's environment variables, then redeploy:
   - **OAuth & Permissions** → *Bot User OAuth Token* goes in `SLACK_BOT_TOKEN`.
   - **Basic Information** → *Signing Secret* goes in `SLACK_SIGNING_SECRET`.
   - The channel ID goes in `SLACK_CHANNEL_ID`. Find it under the channel name → *About* (bottom of the panel).
4. In that channel, type `/invite @grantwatch`.

Try `/grants`, `/grants latest 10`, and `/grants status`. The command only reads stored results, so it always answers within Slack's 3-second limit.

For alerts only, with no slash command: create an *Incoming Webhook* for a channel and set `SLACK_WEBHOOK_URL` instead.

## Self-host (any Indian network)

```bash
go build -trimpath -ldflags="-s -w" -o grantwatch ./cmd/grantwatch
./grantwatch -diagnose       # test every source from this network
./grantwatch -once -v        # one pass (the first one records the baseline)
./grantwatch                 # run continuously, hourly
./grantwatch -serve :8080    # also serve /api/slack and /api/status
```

Without Redis variables, state is kept in `state.json` and `findings.jsonl`. For a systemd setup, see `grantwatch.service`; put secrets in `/etc/grantwatch/grantwatch.env`. A Raspberry Pi or a small Indian VPS is enough. Running from a non-datacenter Indian connection is also the fallback if a site turns out to block cloud IP ranges, which shows up as `forbidden` or `reset` from Vercel.

## Configuration

The sources are in `core/config.json`, which is compiled into the binary. Edit it and redeploy, or set `GRANTWATCH_CONFIG_JSON`, or pass `-config` to the CLI. The per-source fields are:

| Field | Meaning |
|---|---|
| `url` | The listing page or RSS feed to watch |
| `fallback_urls` | Alternatives tried in order when `url` fails |
| `kind` | `"html"` (default) or `"rss"` |
| `keywords` | Replaces the global keyword list for this source |
| `require` | An item must *also* contain one of these words |
| `match_all` | Alert on every new link |
| `same_host_only` | Ignore links to other sites |
| `insecure_tls` | Skip certificate checks; a last resort only |

When a source fails 6 checks in a row, grantwatch sends one "Source health warning", so a broken page never looks like a quiet week.

The `analyst` block controls PDF analysis, which runs only when `ANTHROPIC_API_KEY` is set. `model` is the Claude model (`claude-haiku-5-5`). `effort` is how much the model reasons before answering: `low` by default, and `medium` or `high` for documents with complicated tables. `workers` is how many new documents are downloaded at once, both for their one-line descriptions and for analysis, and `max_doc_mb` is the largest document grantwatch will download.

## Endpoints

| Path | Auth | Purpose |
|---|---|---|
| `/api/cron` | `Authorization: Bearer $CRON_SECRET` | Run one pass (at most one at a time) |
| `/api/status` | same | A readable report with times in IST: each source's ministry, page and health. `?latest=10` adds the 10 most recently found documents (at most 50), each with its title, one-line description, ministry and public link, the same list `/grants` shows. `?diagnose=1` adds a live test of every source from the deployment region, and `?raw=1` adds the stored state for debugging. |
| `/api/slack` | Slack request signature | `/grants` slash command |
