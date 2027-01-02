<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/hero-phone-dark.svg" />
  <source media="(max-width: 600px)" srcset="assets/hero-phone-light.svg" />
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
  <img src="assets/hero-light.svg" alt="Find what matters. Prove what breaks. Example: signed in as Alice, a request for invoice 1043 returns Bob's. Xalgorix finds it, exploits it, has a separate verifier repeat it, and reports it as critical and verified." width="100%" />
</picture>
</p>

# Xalgorix, the open-source AI pentester that proves vulnerabilities

Most scanners detect. Xalgorix proves. An autonomous AI penetration testing agent works through a 22-phase methodology against your web apps and APIs. A separate verifier then exploits every finding again before it reaches your report, so you get proof instead of a list of maybes. It runs on your own machine, with your own LLM key or fully local through Ollama.

<a href="#quick-start"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/button-quick-start-dark.svg" /><img src="assets/button-quick-start-light.svg" alt="Quick start" height="40" /></picture></a> <a href="https://docs.xalgorix.com/?utm_source=github&utm_medium=readme&utm_campaign=oss_docs&utm_content=hero_nav"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/button-docs-dark.svg" /><img src="assets/button-docs-light.svg" alt="Read the docs" height="40" /></picture></a> <a href="https://www.xalgorix.com/?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=hero_badge"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/button-cloud-dark.svg" /><img src="assets/button-cloud-light.svg" alt="Try it in the cloud" height="40" /></picture></a>

[![Latest release](https://img.shields.io/github/v/release/xalgorix/xalgorix?label=release&style=flat&labelColor=333333&color=333333)](https://github.com/xalgorix/xalgorix/releases)
[![GitHub stars](https://img.shields.io/github/stars/xalgorix/xalgorix?label=stars&style=flat&labelColor=333333&color=333333)](https://github.com/xalgorix/xalgorix)
[![Apache 2.0 license](https://img.shields.io/badge/license-Apache_2.0-333333?style=flat&labelColor=333333&color=333333)](LICENSE)
[![Linux and macOS](https://img.shields.io/badge/runs_on-Linux_and_macOS-333333?style=flat&labelColor=333333&color=333333)](#installation)

> [!IMPORTANT]
> Use Xalgorix only on systems you own or have explicit permission to test.

<details>
<summary><strong>Contents</strong></summary>

- [Quick start](#quick-start)
- [The dashboard](#the-dashboard)
- [How it works](#how-it-works)
- [Why Xalgorix](#why-xalgorix) and [how it compares](#how-it-compares)
- [Use cases](#use-cases) and [features](#features)
- [Self-hosted or Xalgorix Cloud](#self-host-or-cloud)
- [Installation](#installation): one line, Go, Docker, Kubernetes, source
- [Configuration](#configuration): models, gateways, integrations, login
- [Running scans](#running-scans): dashboard, command line, source code, service
- [Methodology](#methodology), [reports](#reports) and [settings](#settings)
- Reference: [environment variables](#environment-variables), [provider prefixes](#provider-prefixes), [command line](#command-line), [API](#api), [data storage](#data-storage), [upgrading](#upgrading)
- [Development](#development)
- [Safety](#safety)
- [FAQ](#faq)
- [License](#license) and [links](#links)

</details>

<a name="-quick-start"></a>

## Quick start

Run the three commands below, or [watch the whole setup](#setup-video) in under four minutes.

Install the latest release on Linux or macOS:

```bash
curl -sSL https://www.xalgorix.com/install | bash
```

Choose a provider, a model and enter your key. Local Ollama needs no key:

```bash
xalgorix --setup
```

Start the dashboard, then open `http://127.0.0.1:9137`:

```bash
xalgorix --web
```

<a name="setup-video"></a>

The same setup on video, from an empty terminal to a first report. It has captions and starts muted, so turn the sound on for the voice:

https://github.com/user-attachments/assets/fb8d69e8-9eaf-41a5-911e-403af34e1f06

[Watch it on YouTube](https://youtu.be/PSk2xDJ3BsQ) in full quality, with chapters.

<sub>Music: ["Teaser Background Music"](https://freesound.org/s/560738/) by Migfus20, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), shortened and rearranged.</sub>

Setup stores the key in `~/.xalgorix.env`, readable only by you, and can start the dashboard for you. You can change the provider at any time under **Settings → LLM**, or run setup again.

For best results, use a current frontier model with strong reasoning, a long context and reliable tool calling, such as the latest capable GPT, Claude or Gemini model. Smaller and local models work too, but may need more supervision on long scans.

Prefer Docker, Go, Kubernetes or a source build? See [Installation](#installation).

> [!TIP]
> **Rather skip the setup?** [Xalgorix Cloud](https://www.xalgorix.com/signup?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=quickstart_tip) runs the same engine in your browser, with no install, no LLM key and no token bill. Packs start at $10 without a subscription, and credits never expire.

## The dashboard

Start scans, watch them work, read findings and download reports from one local page. It works in dark and light, on a phone, and in English and Chinese.

<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/dashboard-phone-dark.webp" />
  <source media="(max-width: 600px)" srcset="assets/dashboard-phone-light.webp" />
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-dark.webp" />
  <img src="assets/dashboard-light.webp" alt="Xalgorix self-hosted AI pentesting dashboard: running scans with their current phase, findings by severity and what needs attention" width="100%" />
</picture>
</p>

The targets and findings in these pictures are examples.

## How it works

1. **Explore.** The agent maps the target: hosts, pages, parameters, logins and APIs. It drives a real browser and the usual command-line tools itself.
2. **Exploit.** It works through [22 phases](#methodology), from injection and SSRF to access control and business logic, and tries to exploit what it suspects.
3. **Re-test.** A separate verifier repeats each finding on its own. What it can't settle is marked for review and never presented as confirmed.
4. **Report.** You get severity, CVSS score, evidence, steps to reproduce and a fix, in the dashboard and as a branded PDF.

<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/scan-phone-dark.webp" />
  <source media="(max-width: 600px)" srcset="assets/scan-phone-light.webp" />
  <source media="(prefers-color-scheme: dark)" srcset="assets/scan-dark.webp" />
  <img src="assets/scan-light.webp" alt="A running Xalgorix scan in phase 6 of 22: finished phases are ticked, active ones are marked, and one that does not apply is skipped" width="100%" />
</picture>
</p>

Every finding shows where it is, how bad it is and how it was verified:

<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/finding-phone-dark.webp" />
  <source media="(max-width: 600px)" srcset="assets/finding-phone-light.webp" />
  <source media="(prefers-color-scheme: dark)" srcset="assets/finding-dark.webp" />
  <img src="assets/finding-light.webp" alt="A verified Xalgorix finding: critical SQL injection with CVSS 9.8, its endpoint, CWE and OWASP class, how it was verified, and a plain description" width="672" />
</picture>
</p>

<a name="-why-xalgorix"></a>

## Why Xalgorix

- **An AI agent, not a template engine.** It reasons about login flows, business logic, IDOR/BOLA and chained exploits that signature scanners miss.
- **Verified findings.** A separate verifier reproduces each finding. Inconclusive ones are flagged for review, never dressed up as confirmed.
- **Self-hosted and private.** It runs on your machine with your own LLM key, and nothing is sent to Xalgorix. With a local model and your own callback server, nothing leaves your network except traffic to the target.
- **Your choice of model.** OpenAI, Anthropic, DeepSeek, Gemini, Groq, Ollama, MiniMax, or any OpenAI-compatible gateway such as [LiteLLM](#litellm-and-other-gateways). You control the model, the reasoning effort and the cost.
- **Reports you can hand over.** Branded PDFs with CVSS scores, proof of concept and remediation.

### How it compares

| | **Xalgorix** | Template scanners, such as Nuclei | Crawling scanners, such as OWASP ZAP | Commercial DAST |
| --- | --- | --- | --- | --- |
| Approach | Autonomous AI agent | Signatures and templates | Spider and active rules | Signatures and heuristics |
| Business logic, IDOR, auth bypass | Yes | Limited | Limited | Partial |
| Proves impact by exploiting | Yes, with a separate verifier | No | No | Partial |
| False positives | Low, each finding is exploited again first | Depends on the template | High | Medium |
| Self-hosted, data stays local | Yes | Yes | Yes | Usually cloud |
| Bring your own LLM | Yes | Not applicable | Not applicable | No |
| Branded PDF reports | Yes | No | Basic | Yes |
| Cost | Open source, plus your LLM | Free | Free | $$$ |

This is a directional comparison. Nuclei and ZAP are excellent at what they do; Xalgorix adds the reasoning and the proof on top. Coming from ARTEX? See [how Xalgorix compares](https://www.xalgorix.com/compare/artex?utm_source=github&utm_medium=readme&utm_campaign=compare_artex&utm_content=hero_note): license, safe defaults, and when an ARTEX fork may still suit you better.

## Use cases

- **Penetration testing.** Run the full methodology against an authorized target: reconnaissance, injection, SSRF, IDOR, auth bypass, race conditions and more, verified before reporting.
- **Bug bounty hunting.** Point it at an in-scope target. The agent maps the attack surface, tests the common vulnerability classes and returns verified findings with CVSS scores and proof.
- **Red team operations.** Scan many targets, or all subdomains of a domain, to map an organization's external attack surface.
- **Security research.** The novel vulnerability phase pushes the agent beyond known patterns, with the model and reasoning depth you choose.
- **Continuous testing.** Run it as a service, scan on a schedule, and send findings to Discord or Telegram.
- **DAST automation.** Browser-driven tests cover logins, forms, JavaScript-rendered pages and runtime behavior. Caido is supported for looking at the traffic.

## Features

| Area | What you get |
| --- | --- |
| Dashboard | Local web UI on `127.0.0.1:9137`, live status, bulk actions, and scans that recover after a restart |
| Scanning | One target, many targets, all subdomains, or a signed-in web app, with the phases you choose |
| Live view | Tool calls, agent messages, findings, errors, HTTP and LLM activity as they happen |
| Findings | One list across all scans, severity filters, CVSS details and verification status |
| Reports | Branded PDFs with your company name and logo |
| Access control | Two signed-in accounts and a signed-out visitor compared request by request, to find one user reaching another's data (IDOR/BOLA) |
| API files | OpenAPI, Swagger and Postman files, HAR recordings, Burp exports and mobile apps as a starting map of the endpoints |
| Your own assistant | An [MCP server](#use-your-own-ai-assistant-mcp) that lends the testing tools to a coding assistant you already use, with no API key |
| Integrations | Discord and Telegram notifications, AgentMail test inboxes for verification emails and one-time codes |
| Configuration | Model, notifications, proxy, runtime, browser, login, rate limits and resources, all from the dashboard |
| Safe defaults | Local only until you set a login, and a limit on parallel scans that follows the machine's resources |

<a name="self-host-or-cloud"></a>

## Self-hosted or Xalgorix Cloud

Xalgorix is free and open source, and you can self-host it forever. [Xalgorix Cloud](https://www.xalgorix.com/?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=compare_intro) runs the same engine for people who would rather not manage LLM keys, token bills, a large privileged container or their own callback server.

<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/cloud-phone-dark.webp" />
  <source media="(max-width: 600px)" srcset="assets/cloud-phone-light.webp" />
  <source media="(prefers-color-scheme: dark)" srcset="assets/cloud-dark.webp" />
  <img src="assets/cloud-light.webp" alt="Xalgorix Cloud dashboard: a running scan, open issues, a security score, and the issues that need attention with their proof" width="100%" />
</picture>
</p>

| | **Self-hosted**, this repo | **[Xalgorix Cloud](https://www.xalgorix.com/?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=compare_table_header)** |
| --- | --- | --- |
| Price to start | Free engine, Apache-2.0 | Packs from $10 without a subscription, or plans from $49 a month. [Pricing](https://www.xalgorix.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=compare_table_price) |
| LLM | Your own key, or fully local with Ollama | Included, no key and no token bill |
| Cost per scan | Your LLM tokens, depending on target size and model | 1 credit per target or live host, up to 3 for very long scans. [How credits work](https://www.xalgorix.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=compare_table_credits) |
| Setup | One-line installer, or Docker (image of about 6 to 8 GB, `--privileged`) | Nothing to run, start from the browser |
| Callbacks for blind vulnerabilities | Public Interactsh by default, or your own server | Managed DNS, HTTP and SMTP listeners |
| Schedules and alerts | Built-in scheduler with Discord and Telegram, on your host | Daily schedules with Slack, Discord and webhooks on Pro and Max |
| Sharing | One login, PDF reports | Share links, password-protected on Pro and Max. Private deployments through [sales](mailto:sales@xalgorix.com) |
| Updates | The binary updates itself from GitHub Releases. With Docker, pull a new tag | Managed for you |
| Data | Stays on your infrastructure, works offline with local models | Runs on our infrastructure, DPA available |

**Self-host** if data must stay on your network, you want full control, or you work offline. **Use Cloud** if you'd rather pay per target than per token and run nothing yourself.

<a href="https://www.xalgorix.com/signup?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=cta_signup"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/button-cloud-scan-dark.svg" /><img src="assets/button-cloud-scan-light.svg" alt="Start a cloud scan" height="40" /></picture></a> <a href="https://www.xalgorix.com/sample?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=cta_sample"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/button-sample-report-dark.svg" /><img src="assets/button-sample-report-light.svg" alt="See a sample report" height="40" /></picture></a>

See also [pricing](https://www.xalgorix.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=cta_pricing) and the [full comparison with a cost calculator](https://www.xalgorix.com/hosted-vs-self-hosted?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=cta_compare).

<a name="-installation"></a>

## Installation

### One line

```bash
curl -sSL https://www.xalgorix.com/install | bash
```

This downloads the latest release for Linux or macOS (`amd64` or `arm64`) to `/usr/local/bin`, or to `~/.local/bin` without sudo. Set `XALGORIX_INSTALL_DIR` to install elsewhere, or `XALGORIX_VERSION=vX.Y.Z` to pin a version. Then run `xalgorix --setup`. The wizard keeps existing settings when you run it again and hides the key while you type.

### Go

With Go 1.26 or newer:

```bash
go install github.com/xalgord/xalgorix/v4/cmd/xalgorix@latest
```

Go puts the binary in `GOBIN`, or in `$(go env GOPATH)/bin` when `GOBIN` is unset. Add that directory to your `PATH`, then run `xalgorix --setup`.

### Docker

Docker Compose sets the port, the permissions and a persistent volume for you:

```bash
curl -sSLO https://raw.githubusercontent.com/xalgorix/xalgorix/main/docker-compose.yml
docker compose up -d
docker compose logs -f
```

The log shows the generated admin password on the first start. Open `http://localhost:9137` and add your model and key under **Settings → LLM**. You don't need a key to start.

Or run the image directly:

```bash
docker run --rm -p 9137:9137 \
  --privileged \
  -v xalgorix-data:/data \
  xalgord/xalgorix:latest
```

Pass `-e XALGORIX_LLM=openai/gpt-5.6 -e XALGORIX_API_KEY=your_key` to set the model up front. The image is published for `linux/amd64` and `linux/arm64`.

<details>
<summary><strong>Why <code>--privileged</code>, what the image contains, and how to update it</strong></summary>

**Permissions.** `--privileged` gives the tools the access they have when run as root on a host. Docker's default sandbox drops capabilities such as `NET_ADMIN` and filters system calls, which breaks low-level tools: iptables and route changes, ARP spoofing, tun/tap VPNs, ptrace-based debuggers and masscan's interface tuning. An image can't grant itself these, so they are set at run time. For fewer permissions, replace `--privileged` with `--cap-add=NET_ADMIN --cap-add=NET_RAW --cap-add=SYS_PTRACE --security-opt seccomp=unconfined`.

**Isolation.** The container runs as root by design, because installing missing tools at run time needs it. Treat it as a disposable, network-isolated sandbox, and never expose the dashboard publicly without a login.

**Login.** The image listens on `0.0.0.0` inside the container, which the engine refuses to do without a login. If you set none, it generates a random admin password on first run and prints it to the log. Set `XALGORIX_USERNAME` and `XALGORIX_PASSWORD` (or `XALGORIX_PASSWORD_HASH`) to use your own.

**Tools.** nmap, nuclei, httpx, subfinder, dnsx, naabu, katana, ffuf, gobuster, dalfox, feroxbuster, sqlmap, masscan, nikto, whatweb, hydra and more are preinstalled, plus Chromium for browser-assisted testing. The package managers (apt, go, cargo, pipx, npm) stay available, so the agent can install what is missing.

**Data and updates.** Scan data lives on the `/data` volume. The binary never updates itself inside the container (`XALGORIX_NO_AUTO_UPDATE=1`); pull a new tag instead. nuclei and its templates are refreshed on every image build. Pass `--build-arg NUCLEI_VERSION=vX.Y.Z` to pin the engine, or `NUCLEI_REFRESH=0 ./redeploy.sh` to reuse Docker's cache.

</details>

### Kubernetes

The Helm chart is in [`deploy/chart`](deploy/chart). There is no hosted chart repository, so install from a checkout:

```bash
git clone https://github.com/xalgorix/xalgorix.git
cd xalgorix
helm install xalgorix deploy/chart \
  --namespace xalgorix --create-namespace \
  --set auth.username=admin \
  --set auth.password=change-me \
  --set env.secret.XALGORIX_LLM=openai/gpt-5.6 \
  --set env.secret.XALGORIX_API_KEY=your_openai_api_key
```

<details>
<summary><strong>Chart notes: access, storage, settings and permissions</strong></summary>

- The chart installs the release named as `appVersion` in `Chart.yaml`. Add `--set image.tag=<version>` for a different one.
- The dashboard listens on port `9137`. Expose it with `ingress.enabled` (Ingress controller) or `httproute.enabled` (Gateway API), never without a login.
- Scan data and saved settings live on a volume mounted at `/data` (see `persistence` in `values.yaml`). Settings changed in the dashboard are written to `/data/.xalgorix.env` and win over chart values on restart.
- Pass any `XALGORIX_*` variable through `env.raw`, `env.config` or `env.secret`. The login goes in `auth`, or point `auth.existingSecret` at a Secret with `XALGORIX_USERNAME` and `XALGORIX_PASSWORD`.
- The tools expect the same permissions as the Docker image (`NET_ADMIN`, `NET_RAW`, `SYS_PTRACE`, seccomp `Unconfined`). See the `securityContext` examples in `values.yaml`.

</details>

### Build from source

You need Linux or macOS, Go 1.26 or newer, and Node.js with npm for the web UI.

```bash
git clone https://github.com/xalgorix/xalgorix.git
cd xalgorix
make build
sudo install -m 755 build/xalgorix /usr/local/bin/xalgorix
```

`make build` builds the web UI into `internal/web/static`, then the Go binary.

## Configuration

`xalgorix --setup` and the Settings page cover most needs. To configure by file, edit `~/.xalgorix.env`:

```bash
XALGORIX_LLM=openai/gpt-5.6
XALGORIX_API_KEY=your_openai_api_key
```

The model is an example. You can enter newer model IDs without waiting for a Xalgorix release.

Sources are read in this order, and later ones win:

1. `/etc/xalgorix.env`
2. `/home/<sudo-user>/.xalgorix.env`, when started through `sudo`
3. `~/.xalgorix.env`
4. Variables already set in the process

### Other OpenAI-compatible providers

```bash
XALGORIX_LLM=custom/security-model
XALGORIX_API_BASE=https://your-provider.example/v1
XALGORIX_API_KEY=your_provider_api_key
```

### Sign in with an account instead of a key

For some providers the dashboard can use an account instead of an API key: open **Settings > LLM**, pick the provider and set **Sign in with** to **Account sign-in**. Check first that your provider allows its subscription to be used from other tools. Several don't, and an API key is then the right choice. If you already use a coding assistant, you can also let it [drive Xalgorix's tools](#use-your-own-ai-assistant-mcp), which needs neither.

### LiteLLM and other gateways

`XALGORIX_API_BASE` accepts any OpenAI-compatible `/v1/chat/completions` endpoint, so a [LiteLLM](https://docs.litellm.ai/) proxy works as it is. That covers GitHub Copilot, Claude Opus, Codex-style models, OpenRouter, Azure OpenAI and local models: LiteLLM handles the upstream login, and Xalgorix talks to the gateway.

<details>
<summary><strong>Example with LiteLLM</strong></summary>

LiteLLM's `config.yaml`:

```yaml
model_list:
  - model_name: claude-opus-5
    litellm_params:
      model: github_copilot/claude-opus-5   # or openrouter/…, azure/…, ollama/…
general_settings:
  master_key: sk-local-litellm-key
```

Point Xalgorix at it:

```bash
XALGORIX_LLM=custom/claude-opus-5              # the LiteLLM model_name
XALGORIX_API_BASE=http://localhost:4000/v1     # your LiteLLM proxy
XALGORIX_API_KEY=sk-local-litellm-key          # LiteLLM master_key or virtual key
```

Keep the `custom/` (or `openai/`) prefix, so the model name is sent as you wrote it and the standard OpenAI request format is used.

</details>

### Integrations

```bash
GEMINI_API_KEY=AIza...
AGENTMAIL_POD=am_us_pod_47
AGENTMAIL_API_KEY=ak_...
XALGORIX_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...
XALGORIX_DISCORD_MIN_SEVERITY=high
```

### Dashboard login

```bash
XALGORIX_USERNAME=admin
XALGORIX_PASSWORD=change-this-password
```

For production, use `XALGORIX_PASSWORD_HASH` with a bcrypt hash instead of the plain password.

### API access for automation

Give your backend, CI or scripts their own token instead of the dashboard login. Set `XALGORIX_API_TOKEN`, or `XALGORIX_API_TOKENS` for a comma-separated set while you rotate, and send it as `Authorization: Bearer <token>`.

A token opens the `/api/*` routes and the scan event WebSocket. It never opens the dashboard or the operator-only settings routes, never creates a browser session, and doesn't count toward the login rate limit. Tokens are compared in constant time against stored SHA-256 digests. The dashboard login keeps working alongside.

## Running scans

### From the dashboard

1. Open `http://127.0.0.1:9137` and select **New scan** in the top bar.
2. Enter one or more targets and choose the scan type.
3. Open **Options** to pick methodology phases, add instructions, or set a company name and logo for the report.
4. Watch it on Overview, on the scan's own page, or in Live feed.
5. Read the findings, then download the report.

| Scan type | Best for |
| --- | --- |
| Single target | Testing exactly the URL or host you entered |
| All subdomains | Finding a domain's subdomains first, then scanning each one |
| Web app (DAST) | Testing a signed-in app by driving a real browser |

A severity filter changes the live feed and the notifications only. The PDF report and `/api/findings` always include everything the agent found.

### From the command line

```bash
xalgorix --target https://example.com
```

With your own instructions:

```bash
xalgorix --target https://app.example.com --instruction "Focus on SQL injection, IDOR, and auth bypass. Avoid destructive tests."
```

### Test behind a login

Give the scan a session and it tests what a signed-in user sees. In the dashboard, open **New scan > Options > Signed-in testing** and paste the headers your browser sends once you are signed in, one `Header: value` per line:

```text
Cookie: session=...
```

Add a **second account** if you can. Xalgorix then repeats requests as the first account, as the second and signed out, and compares the answers. That is how it proves that one user can open another user's order, invoice or profile (IDOR/BOLA). Use test accounts, not real customers' accounts.

On the command line, set the same values in the environment or in `~/.xalgorix.env`:

```bash
XALGORIX_TARGET_AUTH="Cookie: session=..."
XALGORIX_TARGET_AUTH_B="Cookie: session=..."
```

To have the agent work through menus, submenus, tabs and dialogs in a real browser, pick the scan type **Web app (DAST)**. The browser extension this needs is built in.

### Test an API from its description

A scan finds more when it knows the endpoints. Under **New scan > Options > API description or recording**, upload any of these:

- an OpenAPI or Swagger file (`.json`, `.yaml`)
- a Postman collection (`.json`)
- a recording of your browser's traffic (`.har`), or a Burp export (`.xml`)
- an Android app (`.apk`, `.apks`, `.xapk`, `.aab`), to read the addresses it calls

On the command line, set `XALGORIX_SCAN_CONTEXT` to the file's path. Recordings can contain passwords and live sessions, so treat them like passwords.

### Use your own AI assistant (MCP)

Already working with a coding assistant? Xalgorix can lend it the testing tools over the [Model Context Protocol](https://modelcontextprotocol.io). Your assistant does the thinking, and Xalgorix sends the requests, drives the browser, proves findings and saves them. It never calls a model itself, so it needs no provider and no API key. Available in releases after v4.6.247.

The assistant starts the server itself. Name the site you are allowed to test:

```bash
claude mcp add xalgorix -- xalgorix --mcp --target https://staging.example.com
```

```bash
codex mcp add xalgorix -- xalgorix --mcp --target https://staging.example.com
```

<details>
<summary><strong>Other assistants</strong></summary>

Most of them read a JSON file with this entry. In Antigravity it is `mcp_config.json`:

```json
{
  "mcpServers": {
    "xalgorix": {
      "command": "xalgorix",
      "args": ["--mcp", "--target", "https://staging.example.com"]
    }
  }
}
```

OpenCode uses its own form in `opencode.json`:

```json
{
  "mcp": {
    "servers": {
      "xalgorix": {
        "type": "local",
        "command": ["xalgorix", "--mcp", "--target", "https://staging.example.com"]
      }
    }
  }
}
```

</details>

Then ask in your own words, for example: *"Use xalgorix. Open every menu, then check whether the second account can read the first account's orders."*

**What it may reach**

- The tools test only the hosts you name with `--target`. Everything else is refused where the request would leave, redirects and requests made by a page included. The assistant can't change this, and neither can text on a page that tries to trick it. Repeat `--target` for more hosts. A port in the address limits testing to that port.
- If a page needs another host to work, such as a sign-in page or a CDN, add it with `--allow-host login.example.net` or `--allow-host '*.example.net'`. The browser may open it, for example to sign in, but no check runs against it. Allow only hosts you trust: scripts in a page can send them requests, and browsers send cookies to every port of the same host name.
- It has no shell, file or search tools. Your assistant has its own, under its own permissions.
- To test an app on this machine, put `XALGORIX_ALLOW_LOCAL_TARGETS=true` in your own `~/.xalgorix.env`. No `sudo` is needed here, because your assistant starts the server as you. It only takes effect when a target you name is on this machine.

**Accounts, API files and rules**

- `XALGORIX_TARGET_AUTH`, `XALGORIX_TARGET_AUTH_B` and `XALGORIX_SCAN_CONTEXT` work [as in a scan](#test-behind-a-login). Put them in `~/.xalgorix.env` rather than in the assistant's settings.
- The browser starts signed in as the first account when its session is a cookie. The assistant can send a request as either account, or signed out, by name.
- Sessions are taken out of what the tools return. That guards against accidents, not against a page built to reveal its own session, so use test accounts. A plain text file given as `XALGORIX_SCAN_CONTEXT` is shown to the assistant word for word.
- If the API file names another host, such as `api.example.com`, add that host with its own `--target`. Otherwise requests to it are refused.
- `--instruction "Leave the billing pages alone"` is shown to the assistant as your rules. If you name a request rate there, tool calls are spaced to keep to it. Opening a page still loads everything on it at once.

**Good to know**

- Findings are saved in `~/.xalgorix/data/mcp/`, one folder per session that has any. They don't appear in the dashboard, and there is no PDF report.
- A finding is marked verified only when one of Xalgorix's own checks recorded the proof. What the assistant writes is not enough, and such a finding is marked for manual review. For access control the check proves that the second account got the first account's answer and that signed-out visitors do not. Whether it should have is for you to judge.
- What the tools return goes to your assistant's provider, like everything else in that chat.
- Some checks take minutes. If your assistant gives up too early, raise its limit: `MCP_TOOL_TIMEOUT` (in milliseconds) for Claude Code, `tool_timeout_sec` for Codex.
- Checks for blind vulnerabilities use a public callback service, as in a scan. A callback counts as proof only when one of these tools sent the address to the target and another machine then opened it. An app on your own machine can't be proven this way. Set your own with `XALGORIX_INTERACTSH_SERVER`, or turn them off with `XALGORIX_OOB_DISABLE=true`.

### Scan your code

Point Xalgorix at a codebase, with no deployed app needed: a Git URL, a local folder, or a `.zip` uploaded in the dashboard.

```bash
xalgorix --source ./my-app --code-scan review
```

```bash
xalgorix --source https://github.com/org/app.git --code-scan provision
```

| Mode | What it does | How findings are proven |
| --- | --- | --- |
| `review` | Reads the source, follows user input to dangerous code, and reports what can be reached | In the code. They are labeled as not exploited at run time |
| `provision` | Builds and runs the app on a local port, then pentests it with the source in hand. Falls back to `review` if the app can't be built | By exploiting the running app |

`provision` runs your app's build and start commands in the agent's sandbox and tests only the one local port it started the app on. You can also give a scan both a repository and a live target.

### As a service

The service runs as root and reads its settings from `/root/.xalgorix.env`, not from your own home folder. Run the setup once with `sudo`, and answer `n` when it offers to start the web UI:

```bash
sudo xalgorix --setup
```

Then install and start the service:

```bash
sudo xalgorix --start
```

The service comes back after a reboot. If `/root/.xalgorix.env` is missing, it can't start, and `--start` runs a plain background process instead, which ends at the next reboot.

Follow the log:

```bash
journalctl -u xalgorix -f
```

`--restart`, `--stop` and `--uninstall` manage it, and `--restart-when-idle` waits until all scans are finished. If a scan looks quiet or paused, see [diagnosing scan waits](docs/SCAN_WAITS.md).

### Access from another machine

Set a login first. The server refuses to listen on a network address without one.

```bash
XALGORIX_USERNAME=admin XALGORIX_PASSWORD=change-this xalgorix --web --bind 0.0.0.0
```

<details>
<summary><strong>For the system service</strong></summary>

```bash
sudo tee -a /root/.xalgorix.env >/dev/null <<'ENV'
XALGORIX_BIND=0.0.0.0
XALGORIX_USERNAME=admin
XALGORIX_PASSWORD=change-this
ENV

sudo xalgorix --restart
```

Then open `http://<server-ip>:9137`. If the page doesn't load, allow TCP port `9137` in the server's firewall or cloud security group.

</details>

### Local and internal targets

Xalgorix refuses to scan `localhost`, private address ranges and its own network addresses, because they are the machine it runs on. On a self-hosted machine that only you use, you can allow it to test a local demo or staging app:

```bash
echo 'XALGORIX_ALLOW_LOCAL_TARGETS=true' | sudo tee -a /root/.xalgorix.env
sudo xalgorix --restart
```

The dashboard's own address stays protected even then.

> [!WARNING]
> Keep this off on shared or hosted deployments. It would let a user's scan reach your own machine and internal network. It is off by default. Don't open the Settings page to people you don't trust.

## Methodology

A scan works through 22 phases. You can run all of them, or only the ones an engagement needs.

| | Phase | | Phase |
| ---: | --- | ---: | --- |
| 1 | Reconnaissance | 12 | Race conditions and business logic |
| 2 | Manual vulnerability discovery | 13 | Subdomain takeover |
| 3 | Directory and file discovery | 14 | Open redirect testing |
| 4 | CORS and cookie analysis | 15 | Email security testing |
| 5 | Authentication and session testing | 16 | Cloud and infrastructure |
| 6 | Injection testing | 17 | WebSocket testing |
| 7 | SSRF testing | 18 | CMS-specific testing |
| 8 | IDOR and broken access control | 19 | Broken link hijacking and content spoofing |
| 9 | API and GraphQL testing | 20 | Exploit verification |
| 10 | File upload testing | 21 | Novel vulnerability discovery |
| 11 | Deserialization and RCE | 22 | Final report |

## Reports

Each scan can produce a PDF with:

- **Summary:** executive summary, target and scan details, severity overview
- **Findings:** verified findings with CVSS details, technical analysis and proof of exploitation
- **Evidence:** proof-of-concept commands, scripts, payload notes and observations
- **Remediation:** how to fix each finding and what to do first
- **Branding:** your company or target name and logo

Open, download or delete them from the scan's page or the Reports page.

## Settings

| Tab | What you set there |
| --- | --- |
| LLM | Provider, model, keys, API base, reasoning effort, retries and the iteration cap |
| Rate limit | How many dashboard requests are allowed per window |
| Notifications | Discord webhook, Telegram bot and chat, minimum severity, scan summaries |
| Email | AgentMail pod and key for test inboxes |
| Environment | Everything else: proxy, runtime, browser, login, resources and scan limits |
| Account | Who can use the dashboard |

Some settings need a restart, and the page marks them.

## Environment variables

<details>
<summary><strong>Core</strong></summary>

| Variable | Default | Description |
| --- | --- | --- |
| `XALGORIX_LLM` | none | Provider-native model ID used for LLM requests. |
| `XALGORIX_LLM_PROVIDER` | none | Provider selected by the dashboard, stored separately from the model ID. |
| `XALGORIX_API_KEY` | none | Required LLM provider API key. |
| `XALGORIX_API_BASE` | provider default | Custom OpenAI-compatible API base URL. |
| `XALGORIX_REASONING_EFFORT` | `high` | Reasoning effort: `none`, `low`, `medium`, `high`, or `xhigh` (`xhigh` maps to `high` for Ollama). |
| `XALGORIX_SEND_REASONING_EFFORT` | `false` | Also send `XALGORIX_REASONING_EFFORT` as the `reasoning_effort` field on the chat-completions path. Off by default: enable only if your endpoint and model accept that field and the configured value (an endpoint that rejects it fails every request while this is on). Ollama endpoints always receive it. |
| `XALGORIX_LANGUAGE` | `en` | Output language for AI-generated prose (agent reasoning, notes, findings, report content, post-scan chat). `en` or `zh-CN`. Technical tokens (payloads, commands, URLs, CVE/CWE IDs) always stay in their original form. Non-Latin languages render in the dashboard and HTML report automatically. |
| `XALGORIX_PDF_CJK_FONT` | none | Absolute path to a TrueType (`.ttf`) font with CJK glyphs, used to render non-Latin languages (e.g. Simplified Chinese) in the exported **PDF** report. Only `.ttf` is supported (not `.ttc`/`.otf`). Without a font, the PDF is written in English and characters it cannot draw appear as `?` (the HTML report is unaffected). |
| `XALGORIX_OLLAMA_COMPATIBLE` | `false` | Apply Ollama reasoning semantics to a custom endpoint on a non-standard port. Port `11434` is detected automatically. |
| `XALGORIX_LLM_MAX_INFLIGHT` | `4 × EffectiveMaxInstances` | Most LLM calls at the same time across all running scans. Minimum `1`. |
| `XALGORIX_LLM_MAX_RETRIES` | `5` | Retry count for transient LLM failures. |
| `XALGORIX_MEMORY_COMPRESSOR_TIMEOUT` | `30` | Timeout in seconds for context compression. |
| `XALGORIX_MAX_ITERATIONS` | `0` | Agent iteration cap. `0` means unlimited. |
| `XALGORIX_PPROF_ADDR` | none | Opt-in Go profiler. When set (e.g. `127.0.0.1:6060`), starts a standalone pprof server at `/debug/pprof/` on that address for CPU/heap diagnosis. Disabled by default. Exposes process internals — bind loopback and reach it via an SSH tunnel; never expose publicly. |
| `GEMINI_API_KEY` | none | Optional Gemini key for web-search enrichment. |

</details>

<details>
<summary><strong>Web and security</strong></summary>

| Variable | Default | Description |
| --- | --- | --- |
| `XALGORIX_BIND` | `127.0.0.1` | Web server listen address. |
| `XALGORIX_ALLOWED_HOSTS` | none | Extra hostnames (comma-separated) the dashboard answers to while no login is configured. Without a login it only serves requests addressed to `localhost` or an IP address, which blocks DNS rebinding from web pages. |
| `XALGORIX_TARGET_AUTH` | none | Session of the first account, as `Header: value`. See [Test behind a login](#test-behind-a-login). |
| `XALGORIX_TARGET_AUTH_B` | none | Session of a second account, to test access control between users. |
| `XALGORIX_SCAN_CONTEXT` | none | Path to an API description or recording. See [Test an API from its description](#test-an-api-from-its-description). |
| `XALGORIX_ALLOW_LOCAL_TARGETS` | `false` | Allow scanning locally-hosted apps (localhost / 127.0.0.1 / private IPs) on a self-hosted install. The dashboard's own listener is always protected. Leave off on shared/hosted deployments. |
| `XALGORIX_DISABLE_AUTO_DELEGATE` | `false` | Skip the specialist wave entirely. The root agent does all testing itself (deeper, slower). |
| `XALGORIX_CHECKLIST` | `full` | Methodology depth: `full` (comprehensive 22-phase, default) or `professional` (compact). The full checklist finds significantly more vulnerabilities. |
| `XALGORIX_USERNAME` | none | Dashboard username. |
| `XALGORIX_PASSWORD` | none | Dashboard password. |
| `XALGORIX_PASSWORD_HASH` | none | Preferred bcrypt password hash. |
| `XALGORIX_SCAN_USER_AGENT` | browser UA | User-Agent for target-facing scan traffic. Set it to identify your scans (for example your bug bounty handle). |
| `XALGORIX_SCAN_HEADERS` | none | Extra headers on target-facing traffic, `;` or newline separated (for example `X-Bug-Bounty: yourhandle`). `XALGORIX_SCAN_HEADERS_FILE` reads one per line. |
| `XALGORIX_DATA_DIR` | `~/.xalgorix/data/` | Where scans, notes, schedules and other generated files are stored. Replaces the older `XALGORIX_WORKSPACE`, which still works. |

</details>

<details>
<summary><strong>Integrations</strong></summary>

| Variable | Default | Description |
| --- | --- | --- |
| `AGENTMAIL_POD` | none | AgentMail pod identifier. |
| `AGENTMAIL_API_KEY` | none | AgentMail API key. |
| `XALGORIX_DISCORD_WEBHOOK` | none | Global Discord webhook. |
| `XALGORIX_DISCORD_MIN_SEVERITY` | none | Minimum severity sent to Discord. |
| `XALGORIX_TELEGRAM_BOT_TOKEN` | none | Telegram bot token from @BotFather. |
| `XALGORIX_TELEGRAM_CHAT_ID` | none | Telegram chat/channel ID (numeric or @username). |
| `XALGORIX_TELEGRAM_MIN_SEVERITY` | none | Minimum severity sent to Telegram. |
| `XALGORIX_NOTIFY_SCAN_COMPLETE` | `false` | Send end-of-scan summaries to configured Discord/Telegram destinations. This is opt-in and does not affect per-vulnerability alerts. |
| `CAIDO_PORT` | `0` | Caido proxy port. `0` means auto-detect. |
| `CAIDO_API_TOKEN` | none | Caido API token. |

</details>

<details>
<summary><strong>Rate limits, proxy and runtime</strong></summary>

| Variable | Default | Description |
| --- | --- | --- |
| `XALGORIX_RATE_LIMIT_REQUESTS` | `60` | Dashboard requests per window. |
| `XALGORIX_RATE_LIMIT_WINDOW` | `60` | Dashboard rate-limit window in seconds. |
| `XALGORIX_RATE_RPS` | `10` | Sustained outbound request rate. |
| `XALGORIX_RATE_BURST` | `20` | Outbound burst size. |
| `XALGORIX_USE_PROXY` | `false` | Enable proxy routing. |
| `XALGORIX_PROXY_REQUIRED` | `false` | Require one upstream proxy for target HTTP/browser paths without direct fallback. Where commands are isolated so that the proxy is their only way out (Linux, run as root), `nmap` and `naabu` become a TCP port check through the proxy. |
| `XALGORIX_PROXY_URL` | none | One proxy URL, or several separated by commas with failover. Overrides the proxy file. |
| `XALGORIX_PROXY_FILE` | none | File containing one proxy per line. |
| `XALGORIX_PROXY_ROTATION` | `roundrobin` | Proxy rotation strategy: `roundrobin` or `random`. |
| `XALGORIX_PROXY_ALLOW_DIRECT_COMMANDS` | `false` | With a required proxy, run commands even where they cannot be kept behind it. By default they are refused there, because a tool that ignores the proxy would show the machine's address to the target. Only for a machine whose own firewall blocks direct connections. |
| `XALGORIX_TLS_SKIP_VERIFY` | `false` | Skip TLS verification for testing traffic. |
| `XALGORIX_DISABLE_BROWSER` | `false` | Disable browser automation. |
| `XALGORIX_BROWSER_PATH` | auto | Custom Chrome/Chromium executable path. |
| `XALGORIX_ALLOW_AUTO_INSTALL` | root only | Permit automatic package installation. |
| `XALGORIX_AUTO_INSTALL_SUDO` | `false` | Permit sudo-prefixed auto-installs. |
| `XALGORIX_PROCESS_ISOLATION` | `true` | Run each scan's commands in their own PID namespace (Linux, root). |
| `XALGORIX_PHASE_PLAYBOOKS` | `false` | Send each large methodology phase only while it is in use (shorter prompt per call). |

</details>

## Provider prefixes

When `XALGORIX_API_BASE` is empty, the prefix of the model name decides where requests go:

| Prefix | Default API base |
| --- | --- |
| `openai/` | `https://api.openai.com/v1` |
| `anthropic/` | `https://api.anthropic.com` |
| `deepseek/` | `https://api.deepseek.com/v1` |
| `groq/` | `https://api.groq.com/openai/v1` |
| `google/` | `https://generativelanguage.googleapis.com` |
| `gemini/` | `https://generativelanguage.googleapis.com` |
| `ollama/` | `http://localhost:11434/v1` |
| `minimax/` | `https://api.minimax.io/v1` |

You are not limited to a fixed list of models. The Settings page accepts any model ID you type.

## Command line

<details>
<summary><strong>All flags</strong></summary>

| Flag | Alias | Description |
| --- | --- | --- |
| `--setup` | none | Interactive first-time setup. |
| `--web` | `-w` | Start the Web UI. |
| `--port <port>` | `-p` | Web UI port. Default: `9137`. |
| `--bind <addr>` | none | Bind address. Default: `127.0.0.1`. |
| `--target <target>` | `-t` | Target URL, host, IP, or path. Repeatable. |
| `--instruction <text>` | `-i` | Custom scan instructions. |
| `--header <Name: value>` | `-H` | Identifying header on all target traffic. Repeatable. |
| `--source <repo or path>` | `-s` | Codebase to scan: a Git URL or a local path. |
| `--code-scan <mode>` | none | `review` or `provision`. See [Scan your code](#scan-your-code). |
| `--mcp` | none | Lend the testing tools to your own AI assistant. See [Use your own AI assistant](#use-your-own-ai-assistant-mcp). |
| `--allow-host <host>` | none | With `--mcp`: a host the browser may also open, such as a sign-in page. No check runs against it. Repeatable. |
| `--model <model>` | `-m` | Override `XALGORIX_LLM` for this run. |
| `--update` | `-up` | Update to the latest release. |
| `--version` | `-v` | Print version. |
| `--start` | none | Install and start the system service. |
| `--stop` | none | Stop the system service. |
| `--restart` | none | Restart the system service. |
| `--restart-when-idle` | none | Restart once all scans are finished. |
| `--uninstall` | none | Remove the system service. |
| `--help` | `-h` | Show help. |

</details>

## API

<details>
<summary><strong>All endpoints</strong></summary>

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/scan` | Start or save a scan. |
| `POST` | `/api/stop` | Stop all running scans. |
| `GET` | `/api/status` | Current global status. |
| `GET` | `/api/scans` | List scans. |
| `GET` | `/api/scans/:id` | Get scan detail. |
| `DELETE` | `/api/scans/:id` | Delete a scan and its report data. |
| `GET` | `/api/findings` | List all findings (deduplicated across scans). |
| `GET` | `/api/findings/summary` | Severity tally across all scans. |
| `GET` | `/api/report/:id` | Download a PDF report. |
| `GET` | `/api/instances` | List live and historical instances. |
| `GET` | `/api/instances/:id/events` | Get buffered event history. |
| `POST` | `/api/instances/:id/stop` | Stop a specific instance. |
| `POST` | `/api/instances/:id/start` | Start a saved or completed scan as a new run. |
| `POST` | `/api/instances/:id/restart` | Restart with the same configuration. |
| `POST` | `/api/instances/:id/pause` | Pause a running scan. |
| `POST` | `/api/instances/:id/resume` | Resume a paused scan. |
| `GET` | `/api/egress` | Public IPs scan traffic leaves from (active one marked). |
| `POST` | `/api/upload-logo` | Upload a report logo. |
| `POST` | `/api/upload-targets` | Upload a target list. |
| `POST` | `/api/upload-source` | Upload a `.zip` of a codebase. |
| `GET` | `/api/settings/environment` | List editable environment settings. |
| `POST` | `/api/settings/environment` | Save environment settings. |
| `GET` | `/api/settings/llm` | Get LLM settings. |
| `POST` | `/api/settings/llm` | Save LLM settings. |
| `GET` | `/api/settings/agentmail` | Get AgentMail settings. |
| `POST` | `/api/settings/agentmail` | Save AgentMail settings. |
| `GET` | `/ws` | WebSocket live event stream. |

</details>

<details>
<summary><strong>Health counters in <code>GET /api/status</code></strong></summary>

| Field | Meaning |
| --- | --- |
| `panics_recovered` | Goroutine, HTTP handler, and tool panics that were recovered without crashing. |
| `path_rejections` | Filesystem writes refused by Path_Policy (outside `data_dir` / `~/.xalgorix/` / `/tmp`). |
| `watchdog_kills` | Subprocesses terminated by the per-tool hard-timeout watchdog. |
| `admission_refusals` | Scan admission requests denied due to the concurrency ceiling. |
| `llm_inflight_cap` | Effective `XALGORIX_LLM_MAX_INFLIGHT` value for this process. |
| `data_dir` | Resolved Data_Dir in use. |
| `allow_list` | Filesystem roots accepted by Path_Policy. |

</details>

See [API access for automation](#api-access-for-automation) for tokens.

## Data storage

Scans live in `~/.xalgorix/data/`, or in the folder you set with `XALGORIX_DATA_DIR`. In the Docker image and the Helm chart that is the `/data` volume.

```text
~/.xalgorix/data/
|-- _saved/
|-- _schedules/
|-- logos/
|-- queue_state.json
`-- <target>/
    `-- <date>/
        `-- <scan-id>/
            |-- scan.json
            `-- report.pdf
```

Past scans stay on disk, so the dashboard shows them again after a refresh or a restart.

## Upgrading

The installed binary updates itself from GitHub Releases. To update by hand:

```bash
xalgorix --update
```

<details>
<summary><strong>Coming from a version that wrote scans to the current folder</strong></summary>

Scans, notes, schedules and other generated files are now stored in `~/.xalgorix/data/`, not in the folder you started Xalgorix from. To keep the old behavior:

```bash
export XALGORIX_DATA_DIR=$(pwd)
```

If Xalgorix finds old files (`notes.json`, `_schedules/`, `vulnerabilities.json` or `YYYY-MM-DD/scan-*` folders) in the current folder and `XALGORIX_DATA_DIR` is unset, it prints one `[MIGRATION]` note at startup. It never reads, copies or deletes those files by itself.

</details>

## Development

| Task | Command |
| --- | --- |
| Install web UI dependencies | `make webui-install` |
| Build everything | `make build` |
| Run the tests | `go test ./...` |
| Run the web UI from source | `go run ./cmd/xalgorix --web` |
| Run the frontend dev server | `make webui-dev` |

## Safety

Xalgorix runs real attacks. Use it only against systems you own or have explicit written permission to test, within the scope and rules you agreed. Read a scan's instructions before you start it.

These defaults keep it a tool for authorized testing:

- **The dashboard stays local.** It listens on `127.0.0.1:9137`. A network address needs `XALGORIX_USERNAME` plus `XALGORIX_PASSWORD` or `XALGORIX_PASSWORD_HASH`, or the server refuses to start. Without a login it answers only requests addressed to `localhost` or an IP address, so a web page can't reach it through DNS rebinding. Add other names to `XALGORIX_ALLOWED_HOSTS`. Without a login, the settings backup (it holds every key) downloads only from the dashboard's own Settings page.
- **The agent can't target its operator.** Loopback, the machine's own addresses and the dashboard are refused as targets. Testing a local app is a choice you make with `XALGORIX_ALLOW_LOCAL_TARGETS`, and the dashboard's port stays protected even then.
- **Requests are limited.** 10 requests per second and host, with a burst of 20 (`XALGORIX_RATE_RPS`, `XALGORIX_RATE_BURST`). Adjust them, and any proxy, to your engagement's rules.
- **Scans are separated.** On Linux as root, each scan's commands run in their own PID namespace (`XALGORIX_PROCESS_ISOLATION=true`). Like any tool that reads content an attacker controls, run the agent in a disposable environment without credentials beyond the engagement's.
- **Nothing is installed silently.** Automatic installs are off for non-root users. Turn them on only where you trust the environment.
- **You can identify your traffic.** Scans use a common browser User-Agent unless you set one. For bug bounty programs and client work, set `XALGORIX_SCAN_USER_AGENT`, or add headers with `XALGORIX_SCAN_HEADERS`, for example `X-Bug-Bounty: yourhandle`. Separate several with `;`.

**Report abuse:** if you believe Xalgorix was used against your systems without authorization, email [security@xalgorix.com](mailto:security@xalgorix.com).

## FAQ

### What is Xalgorix?

Xalgorix is a free, open-source AI penetration testing tool. An autonomous LLM agent runs a 22-phase pentest methodology against web applications and APIs (reconnaissance, injection, SSRF, IDOR, auth bypass, business logic and more), then a separate verifier re-exploits every candidate finding before it is reported. You get exploit-verified vulnerabilities with CVSS scores, proof-of-concept evidence and remediation in a branded PDF report.

### Is Xalgorix free?

Yes. The engine is open source under the Apache 2.0 license and you can self-host it with no limits. You only pay your own LLM provider for the tokens a scan uses, or nothing at all with a local model through Ollama. [Xalgorix Cloud](#self-host-or-cloud) is an optional hosted version for people who would rather not run it themselves.

### Which LLMs does Xalgorix support?

OpenAI, Anthropic, Google Gemini, DeepSeek, Groq and other hosted providers, local models through Ollama, and any OpenAI-compatible endpoint, including [LiteLLM](#litellm-and-other-gateways), OpenRouter and Azure OpenAI. See [Provider prefixes](#provider-prefixes) for the full list. A current frontier model with strong reasoning and reliable tool calling gives the best results on long autonomous scans.

### Can I use my own AI assistant instead of an API key?

Yes. `xalgorix --mcp --target <url>` lends the testing tools to a coding assistant you already use, such as Claude Code, Codex, Antigravity or OpenCode. The assistant does the reasoning, so Xalgorix needs no API key. You steer the test yourself in the chat; for a long scan that runs on its own and ends in a report, use the dashboard. See [Use your own AI assistant](#use-your-own-ai-assistant-mcp).

### How is Xalgorix different from Nuclei or OWASP ZAP?

Nuclei matches known templates and ZAP crawls an application and applies active scan rules. Xalgorix is an AI agent that reasons about authentication flows, access control and business logic, chains steps together, and then proves each finding by re-exploiting it. The tools complement each other: the Docker image ships nuclei, httpx, ffuf, sqlmap and other scanners that the agent drives itself. See [How it compares](#how-it-compares).

### Does Xalgorix send my data anywhere?

Nothing is sent to Xalgorix. Scan context goes only to the LLM provider you configure, or stays on your machine with a local model. Blind-vulnerability (out-of-band) callbacks use public Interactsh servers unless you set `XALGORIX_INTERACTSH_SERVER` to your own, so with a local model and your own callback server, nothing leaves your network except traffic to the target.

### Can I scan source code without a running app?

Yes. `xalgorix --source ./my-app --code-scan review` audits the code and traces user input to dangerous sinks with no live target. `--code-scan provision` builds and runs the app locally, then pentests the running instance. See [Scan your code](#scan-your-code).

### Can I run Xalgorix in CI or on a schedule?

Yes. Run it [as a service](#as-a-service), schedule scans from the dashboard, and send findings to Discord or Telegram. Automation can call the [REST API](#api) with a machine token (`XALGORIX_API_TOKEN`). To scan a deployed URL from a workflow, use the [Xalgorix scan action](https://github.com/xalgorix/scan-action) with Xalgorix Cloud.

### Is it legal to use Xalgorix?

Only against systems you own or have explicit permission to test. Xalgorix runs real attacks, so treat it like any other offensive-security tool and follow your engagement's scope and rules. See [Safety](#safety).

## License

Xalgorix is released under the Apache License 2.0. See [LICENSE](LICENSE).

## Links

- [Documentation](https://docs.xalgorix.com/?utm_source=github&utm_medium=readme&utm_campaign=oss_docs&utm_content=links_table)
- [Setup guide video](https://youtu.be/PSk2xDJ3BsQ), 3:44, with chapters and subtitles
- [Xalgorix Cloud](https://www.xalgorix.com/?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=links_table), [pricing](https://www.xalgorix.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=links_table_pricing) and a [sample report](https://www.xalgorix.com/sample?utm_source=github&utm_medium=readme&utm_campaign=oss_to_cloud&utm_content=links_table_sample)
- [Discussions](https://github.com/xalgorix/xalgorix/discussions) for questions, [issues](https://github.com/xalgorix/xalgorix/issues) for bugs
- [Security policy](SECURITY.md) and [disclosure program](https://www.xalgorix.com/vdp)
- [Buy us a coffee](https://buymeacoffee.com/xalgord)

If Xalgorix saves you a triage cycle, [star the repo](https://github.com/xalgorix/xalgorix). Stars are how other pentesters find it.
