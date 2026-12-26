# AttackCanvas

**English** · [Русский](README.ru.md)

Map what the internet can see of a domain or IP address, find what is wrong
with it, and show how to fix it. One Go binary, a web interface and a command
line; nothing else to install.

**[Try the live demo](https://voidsecurity404.github.io/AttackCanvas/)** — a sample
scan of a made-up company, in your browser, no installation.

![AttackCanvas: overview, finding with evidence, attack path on the canvas, table](docs/img/demo.gif)

> **Only scan what you own or have written permission to test.** Passive mode
> sends no HTTP requests or port probes to the target. Active mode asks for
> confirmation every time.

## What it does

- **Discovers** subdomains, IP addresses, ports, services, technologies, URLs,
  certificates and cloud buckets from public sources (certificate transparency,
  DNS, RDAP, Wayback, urlscan.io and others) and, with your consent, from the
  target itself.
- **Finds problems**: known CVEs ranked by CVSS, EPSS and CISA KEV; public
  `.env`, `.git` and source maps; weak CORS and TLS; missing SPF, DMARC,
  MTA-STS and CAA; short DKIM keys; secrets in JavaScript; subdomain and bucket
  takeovers.
- **Tests parameters and forms** (active, with consent): reflected XSS, SQL
  injection (error, boolean and time-based), path traversal / LFI, open
  redirect, server-side template injection, CRLF and OS command injection. Every
  finding is confirmed by a differential, a file-content match or a scaling time
  delay before it is reported — a single reflection or error string is never
  enough — so the false-positive rate stays very low. The payloads are
  read-only: they prove the bug without changing data. Beyond query strings and
  HTML forms it tests **JSON request bodies** and **id-like path parameters**,
  flags a **GraphQL** endpoint with introspection left on, and does a
  conservative error-based **NoSQL injection** check.
- **Logs in for you** (optional): given a login URL and credentials, it submits
  the login form — carrying across CSRF tokens — and scans the whole site with
  the session it gets, so authenticated areas are covered without pasting a
  cookie by hand.
- **Checks access control**: protected-looking resources are requested with and
  without the session; one that returns the same data to an anonymous caller is
  flagged as broken access control / forced browsing (the basis of IDOR).
- **Crawls the site** from each live web root, following links and form targets
  in scope and depth-bounded, so deep pages and their parameters are found and
  fed to the fuzzer and the injection scanner. It skips logout links, so a scan
  of an authenticated area (via a session cookie) keeps its session.
- **Fuzzes paths** with SecLists wordlists and soft-404 calibration, recursively
  descending into the directories it finds (like ffuf's `-recursion`).
- **Stays polite**: every request to a target goes through one shared per-host
  rate limit with random jitter and a concurrency cap, and backs off
  automatically (honouring `Retry-After`) when a host answers `429`/`503` or
  starts failing — so a scan is steady and slow rather than a flood that gets
  the scanner blocked.
- **Explains them**: every finding has a CWE and OWASP reference, a fix and the path
  from your domain to the problem; web and TLS findings also show the evidence,
  with secrets masked.
- **Tracks them**: mark a finding as confirmed, fixed or accepted; if a fixed
  one comes back in a later scan, it is reopened. Compare scans, watch a target
  and get changes by Telegram or webhook.
- **Reports** as PDF, HTML, Markdown, CSV, SARIF, JSON, an Obsidian vault or a
  URL list, in English or Russian.

## Screenshots

**The canvas**: every host is a frame with its ports, services, pages and
problems inside; the riskiest come first.

![The canvas with the whole scan](docs/img/graph.png)

| Overview | Finding with evidence and fix |
| --- | --- |
| ![Overview: risk, what to fix first](docs/img/overview.png) | ![A finding with masked evidence](docs/img/finding.png) |
| **Attack path** | **Table** |
| ![The path to the finding on the canvas](docs/img/attack-path.png) | ![All nodes in a table](docs/img/table.png) |

<details><summary>On a phone</summary>

<img src="docs/img/mobile.png" width="320" alt="The interface on a phone">

</details>

## Quick start

Download a binary from [Releases](https://github.com/voidsecurity404/AttackCanvas/releases),
or build it (Go 1.26+ and Node.js):

```sh
git clone https://github.com/voidsecurity404/AttackCanvas.git
cd AttackCanvas
./start.sh          # http://localhost:8081
```

Or with Docker, which also brings nmap and Chromium:

```sh
docker compose up -d
docker compose logs | grep token    # link with the access token
```

Click **View a sample scan** to look around without scanning anything.

`nmap` (better service versions) and Chromium or Firefox (screenshots) are
used when installed. API keys for Shodan, Censys, VirusTotal, SecurityTrails and
others are optional.

## Command line and CI

```sh
reconcli example.com                              # passive
reconcli -active -profile quick example.com       # active, authorised targets only
reconcli -active -html report.html example.com
reconcli -active -fail-on high -new-only -sarif out.sarif example.com
```

`-fail-on` makes the exit code 1 when a finding of that severity exists, so a
scan can guard a pipeline; `-new-only` ignores what was already known. Build it
with `make cli`. Language: `ATTACKCANVAS_LANG=en|ru`, otherwise the system locale.

## MCP server — for AI coding agents

`attackcanvas-mcp` lets an AI coding agent (Claude Code, Codex, OpenCode) run
AttackCanvas over the [Model Context Protocol](https://modelcontextprotocol.io):
it speaks MCP on stdio and drives the same scan engine as the GUI and
`reconcli`. Build it with `make mcp` and put `attackcanvas-mcp` on your `PATH`.

Scans are asynchronous — `start_scan` returns a `scan_id` at once, then the
agent polls. **Active probing runs only when the call passes `authorized: true`;
otherwise the server refuses**, so an autonomous agent can never launch active
probes by accident. The scope guard always applies.

Tools: `start_scan`, `scan_status`, `cancel_scan`, `get_findings`, `report`
(json/md/sarif/csv/html), `gate` (CI pass/fail), `diff`, `list_scans`.

Setup (copy-paste configs in [`docs/mcp/`](docs/mcp/)):

- **Claude Code** — `claude mcp add attackcanvas -- attackcanvas-mcp`, or add
  `docs/mcp/claude-code.json` to your project as `.mcp.json`.
- **Codex** — merge `docs/mcp/codex.toml` into `~/.codex/config.toml`.
- **OpenCode** — merge `docs/mcp/opencode.json` into your `opencode.json`.

## Safety and privacy

- **Scope guard**: active requests go only to the target's domain and the IPs it
  resolves to, never to neighbours, mail or DNS providers. Redirects out of scope
  are not followed. A name that points at a local address (`127.0.0.1`,
  `192.168.x.x`) is not scanned unless you put that address in the scope.
- **Local**: the server listens on `127.0.0.1` and checks `Host` and `Origin`;
  opened to a network, it requires a token. Scans, notes and keys stay in your
  user folder.
- **AI summary is optional and off.** It works with a local Ollama model or with
  Claude. You see the exact text before each request; host names are replaced by
  aliases, and evidence and notes are never included.

## How it is built

A pipeline of 34 sources runs in six stages (discovery, resolution, probing,
web ports, enrichment, analysis) and writes to one graph, which is streamed to
the browser over Server-Sent Events. Backend: Go, SQLite without cgo. Frontend:
Svelte 5 and TypeScript; the canvas is plain HTML cards and SVG lines, no graph library.

```sh
make test                                   # Go tests
cd frontend && npm test && npm run check    # frontend tests and types
go run . -export-demo site                  # the static demo site
```

CI also runs the race detector, staticcheck and govulncheck.

The full manual (sources, settings, HTTP API, adding a source or a check) is in
[docs/manual.ru.md](docs/manual.ru.md), in Russian.

## License

[MIT](LICENSE). Made for authorised security testing and education; you are
responsible for how you use it.
