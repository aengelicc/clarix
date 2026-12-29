<div align="center">

<img src="docs/img/banner.png" alt="Clarix — Pre-deployment security analysis" />

# Clarix

### Pre-deployment security analysis for your codebase.
**Proven open-source scanners + 159 built-in rules + optional LLM deep review — web UI, CLI, Docker, pre-commit.**

<br/>

[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release v1.0.0](https://img.shields.io/github/v/release/aengelicc/clarix?include_prereleases)](https://github.com/aengelicc/clarix/releases)
[![CI](https://github.com/aengelicc/clarix/actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Node 20.19+ or 22.12+](https://img.shields.io/badge/node-20.19+%20%7C%2022.12+-43853d.svg)](https://nodejs.org)
[![Code style: ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit&logoColor=white)](https://pre-commit.com)

[**Quick Start**](#-quick-start) · [**Web UI**](#-web-ui) · [**CLI**](#-cli) · [**Docker**](#-docker) · [**Pre-commit**](#-pre-commit-hook) · [**Frameworks**](#-compliance-frameworks) · [**Rules**](#-rules) · [**Contributing**](#-contributing)

</div>

---

## Why Clarix?

Most security scanners fall into one of three traps: **too slow** (full SAST suites), **too noisy** (thousands of low-signal findings), or **too trusting** (uploads your code to a third-party SaaS).

Clarix is built for the *right before I push* moment:

- **159 built-in rules** out of the box — Security, HIPAA, PCI DSS v4.0.1, GDPR, SOC 2, OWASP Top 10:2025, CIS Controls v8.1.
- **Static-first** — the regex engine needs no API key. Add LLM review only when you want richer findings.
- **Runs everywhere** — web UI, CLI, Docker, or pre-commit hook. Same rules, same reports.
- **SARIF-native** — drop results straight into GitHub Code Scanning.

---

## Features

| | |
|---|---|
| 🛡️ **159 built-in rules** | Security, HIPAA, PCI DSS, GDPR, SOC 2, OWASP Top 10, CIS Controls — no API key required. |
| 🧠 **AI application checks** | For code that uses an AI model: replies that run as code or commands, user text in the system prompt, tools without approval, and more, mapped to the OWASP lists for LLM and agentic applications. |
| 🔎 **Open-source scanners** | Bandit, njsscan, Gitleaks, OSV-Scanner, Checkov, Ruff and Oxlint, merged into one report without duplicates and mapped to each framework. |
| 🔁 **Fix loop** | Turn a report into a short fix plan, rescan, see what was really fixed, and download a report for your auditor. |
| 🕰️ **History** | Every finding of a project over all its scans: when it was found, fixed or came back, and what was decided, with a lifetime report. |
| ⚡ **Performance** | Finds code that gets slow with many users or items, and load tests your running app. |
| 🗺️ **Architecture** | Finds places where the structure does not make sense, with steps to rebuild that part, and draws a map of how your folders depend on each other. |
| 🚪 **Route table** | Every route of FastAPI, Flask, Django and Express apps with its access checks, also those that are added where a router is registered. No AI needed. |
| 🤖 **LLM deep review** *(optional)* | AI-powered context analysis via Anthropic Claude or OpenAI GPT-4o. It also compares code across files, and takes a second look at serious findings. |
| 🌐 **GitHub + local** | Paste a repo URL or browse a local folder. Public or private repos. |
| ⚙️ **Rules manager** | Enable, disable, edit, add, or bulk-toggle rules from the UI. |
| ⏯️ **Background scans** | Scans run on the server. Close the page, come back later, and resume a scan that was cut short. |
| 📤 **Multi-format export** | Markdown, JSON, or SARIF 2.1.0 (GitHub Code Scanning compatible). |
| 🔌 **CI-friendly exit codes** | `0` clean · `1` findings · `2` usage error · `3` scan error. |
| 🐳 **Docker ready** | `docker-compose up` for production. Dual-mode image: API or CLI. |

---

## 🚀 Quick Start

### Prerequisites
- **Python 3.11+**
- **Node.js 20.19+ or 22.12+**

### 1. Clone
```bash
git clone https://github.com/aengelicc/clarix.git
cd clarix
```

### 2. Backend
```bash
cd backend
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` (only required for LLM analysis — static-only mode needs no keys):
```env
LLM_PROVIDER=anthropic          # the default, or openai
ANTHROPIC_API_KEY=sk-ant-...
OPENAI_API_KEY=sk-...
GITHUB_PAT=ghp_...              # only for private repos
```

Bandit and Ruff are installed with Clarix. See which of the [other scanners](#-external-scanners) are missing and how to add them:
```bash
python -m clarix_cli scanners
```

Start it:
```bash
uvicorn app.main:app --reload --port 8000
```

### 3. Frontend
```bash
cd ../frontend
npm install
npm run dev
```

Open **http://localhost:5173** — the dev server proxies API calls to `:8000` automatically.

---

## 🖥️ Web UI

1. Paste a GitHub URL or click **Browse** to pick a local folder.
2. *(Optional)* Open **Analysis Settings** to pick an LLM provider, or toggle **Static analysis only** to skip LLM calls entirely.
3. Click **Start Analysis**.

Clarix follows the light or dark setting of your computer. The switch at the top right picks one for this browser.

Scans run in the background and are listed under the form, so you can close the page and come back. The report opens by itself when the scan is done, with tabs for the fix plan, changes since the last scan, each kind of finding, architecture, compliance and files. The Compliance tab has a view for each [compliance framework](#-compliance-frameworks).

### From report to fixed

1. **Fix plan.** Findings with one cause become one task, worst first, for one framework or all of them. This is free. **Write steps with AI** asks for specific steps. It sends the grouped findings and the lines of code they point at, not whole files, and shows the size of the request first.
2. **Fix.** Download the plan and work through it yourself or with a coding assistant.
3. **Rescan.** The **Changes and audit** tab shows what is fixed, still open and new. A rescan repeats the settings of the scan. If they use AI, Clarix first shows the estimated cost, lets you set a spending limit, and offers a free rescan without AI.
4. **Report.** Press **Report** for a PDF or Word file. The first page is for people who decide: the bottom line, how sure the findings are, the most serious ones, and what the scan cannot tell. Then come charts, next steps, controls, the fix plan and the technical details. Critical and high findings are described in full. Choose **All findings** to describe every one, which can take a minute and more than a thousand pages for a large project. The totals for the whole project are those of the project list and the history.
5. **Audit report.** One HTML file with the scope, tool versions, gaps, controls, findings, false-positive marks and fixes.

A finding only counts as **fixed** when the later scan really looked for it again. If its file was left out, its rule was off or changed, or its scanner did not run, it is **not confirmed as fixed** and still counts as open. The same goes for AI findings that the AI does not repeat, also when it says that they are gone. The reports are evidence of what a scan found. They do not certify compliance.

### History and the lifetime report

Scans of the same product form a **project**. After each scan, Clarix matches the findings with everything that the project ever had, not only with the scan before. So a finding that a scan could not check stays open, and one that comes back is **reopened** with its first date. Open **History** in a report or on the start page.

- **What belongs together.** Scans of one address, one folder, or a checkout whose `origin` is that address. A folder inside a checkout is a project of its own. When two histories that already exist turn out to be the same repository, Clarix asks before it joins them. You can also rename, join or delete projects under the **Project settings** tab of the history.
- **Decisions.** Click a finding to open it, then record a false positive, an accepted risk, that it does not apply, or a note, with your name and the reason. An accepted risk needs an owner and an end date, and counts as open again after that date. A decision holds until the code on that line changes. You can confirm a fix yourself only when the last scan could not check it.
- **False positives** recorded here are also left out of later scans. The other decisions are not: a scan report shows what the scan found, and the history shows what became of it. A possible secret stays in scan reports too, because Clarix keeps no fingerprint of it.
- **Lifetime report.** For all time, or between two dates or scan labels, as HTML, Word, CSV or JSON: open findings at each scan, each fix with its dates, commits and proof, median days to fix, findings that came back, decisions, and what each scan covered. It marks scans that checked less than others. The date of a fix is the date of the scan that showed it.
- **AI findings.** The AI words things differently each time. So when a scan does not report an open AI finding again, Clarix asks the AI about it, once for each version of the file and again when the AI reports something new there. Then one of these happens:
  - **Still there:** it stays open.
  - **The same problem as another open finding:** the two become one, with the earlier date. The other one is listed under **Set aside > Merged** and no longer counted. A security, critical or high finding never goes into a lesser one. Open it and choose **It is a separate problem** if it is one of its own.
  - **Gone:** it is listed under **To confirm > Looks fixed**, with the reason, and still counts as open until a person confirms it. If the code did not change, it is listed under **AI changed its mind**, because nothing was fixed. You can confirm a whole list at once, with your name and reason.
  - **Not asked or not clear:** it stays "not confirmed". When its file did not change and the AI reported nothing new there, nothing happens to it.
- **What this check costs.** The model that reads the files does it, for at most about $2 in each scan (`OLD_FINDINGS_MAX_COST_USD`), inside the spending limit of the scan. The worst findings go first, and the rest wait for the next scan. The estimates before a rescan and before resuming include it.
- **Deleting a scan** deletes its report. The history keeps what it found, without code. Deleting the project deletes all of it, but keeps the false-positive marks.

The first start after an update copies the database to `clarix-before-v2-….db` in `DATA_DIR` and then upgrades it. The scans that are stored already become the start of the history. The copy holds your old reports, so delete it when you no longer need it.

### False positives

Open a finding, press **Mark as false positive** and say why. The mark covers that line of this project until its text changes, or, if you choose so, everything that rule reports in that file. Later scans leave it out. A possible secret can only be marked for the whole file, because Clarix keeps no fingerprint of it. Reports still list it with your reason. **Changes and audit** shows all marks and can remove them.

### Performance

A scan reads the code for things that get slow as an app grows: database queries and web requests in a loop, blocking calls in async Python, copies that grow with every step, and React values that cause extra rendering. It also reports very complex functions. This covers Python, JavaScript and TypeScript, and leaves test code out. These findings do not count as security findings and do not change any compliance result.

Reading code cannot tell how fast an app really is. For that, start your app and run a **load test** on the **Performance** tab:

- Each step keeps more simulated users busy and shows the speed and the errors. You set the limits that count as good enough.
- It needs [Vegeta](https://github.com/tsenart/vegeta), which the Docker image includes. On macOS, use `brew install vegeta`. Elsewhere, download a [release](https://github.com/tsenart/vegeta/releases).
- It only sends GET requests, does not follow redirects, and stops when most requests fail. It can still slow down or stop a server, so test systems that you own, and a test copy if you can.
- It can only test apps on the same machine until you list other hosts in `LOAD_TEST_HOSTS`.
- In Docker, set `LOAD_TEST_HOSTS=host.docker.internal` and test `http://host.docker.internal:<port>/`. On Linux, your app must also accept connections from outside its own machine, for example by listening on `0.0.0.0`.
- The latest result is part of the audit report.

### Architecture

The **Architecture** tab shows whether the parts of your application fit together. It holds the application to the pattern that most of its own code follows, not to a textbook. Without AI, it reports:

- **Imports against the usual direction:** `core` imports from `web`, while everywhere else `web` imports from `core`.
- **Circles:** parts of the application, or single files, that all depend on each other.
- **Files that everything goes through:** many files use them, and they use many others.
- **Routes that skip a layer:** they query the database, while most other routes leave that to a lower layer. For Python only.
- **Settings read all over the code**, although there is a settings file.
- **Files over 1,500 lines.**

Each finding says why it matters and how to rebuild that part step by step. It goes into the fix plan, the history and the reports, but does not change the risk score or any compliance result. This covers Python, JavaScript and TypeScript, and leaves out tests, scripts and migrations.

With an AI review, Clarix also:

- says in plain words what kind of application it is, how it is built, and whether that makes sense;
- looks for the same job done in several places, business rules in the user interface, data kept in the memory of one process, calls to other services without a time limit, and parts with too many jobs;
- gives its opinion on the findings above, with steps for your code. A finding that the AI disputes stays in the report.

An AI finding must name code that was sent, what goes wrong because of it, and a recommendation. Otherwise it is left out. This takes up to six more requests for each AI scan, which count toward the spending limit and the estimate. The verdict rests on the folders and a summary of each file, not on all of the code.

- **Unusual but sound designs:** when a comment in the code explains an import, the finding says **Probably intended** and quotes it. To leave a finding out of later scans, press **This design is intended** and say why. It is stored like a false-positive mark.
- **Small applications** with fewer than 15 source files get no advice about their structure.
- **Many findings:** at most the 10 most important ones of each kind are listed, with the number that was left out.
- **An incomplete map:** the tab says so when many imports could not be followed, because "nothing found" then means little.

### Web routes

The **Architecture** tab lists the routes of FastAPI, Flask, Django and Express applications, with the access checks on the route, on its router, where the router is registered, and on the whole application. A route shows "unknown" when the code does not settle it. Clarix reports a route without a check when the routes next to it have one.

The table comes from reading the code, not from running it. It recognizes checks by their names and by what they do, such as answering with status 401 or 403. So it can miss an unusual one, and it does not say whether a check is the right one.

### AI review across files

Some mistakes show only when two pieces of code are compared. So after the AI has read the files one by one, it does three more things:

1. **Compares related code** about sign-in and sessions, permissions, secrets, running commands, data export, and safety settings with every place that reads them. For each topic it gets one selection of code from the whole application. A finding must name at least two places.
2. **Takes a second look** at critical and high findings, also those of the rules and scanners, with the function, its callers and the access checks of its routes. The finding then shows **AI confirms**, **AI disputes this** or **AI is unsure**, with the reason and the line that proves it. A disputed finding stays in the report and still counts. Only a person can set it aside.
3. **Checks its own earlier findings**, as described under [History](#history-and-the-lifetime-report).

All of this counts toward the spending limit. The progress line shows the number of requests and the estimated cost before each part starts, and the coverage notes say what was left out. A large project has more related code than fits in one request, so this does not compare everything. It needs the review file by file, and does not run in bundle mode. Turn it off with `CROSS_FILE_REVIEW_ENABLED=false`.

### Two models for one scan

Reading the files one by one is most of the text of an AI review, and a cheap model can do it. The deeper checks need more reasoning, but the number of requests for them is limited: comparing related code, judging the design, the second look at critical and high findings, and the project summary. So a scan can use two models. Under **Analysis Settings**, pick **Claude Haiku 5.5, with Claude Sonnet 5.6 for the deeper checks**, or set `ANTHROPIC_MODEL` and `ANTHROPIC_DEEP_MODEL`. By default one model does everything.

- **What this cannot do:** when the cheap model misses a mistake inside one file, the stronger one sees that code only if it is part of a comparison. The second look checks what was found, not what was missed. The rules and scanners find the same with any model.
- **Cost:** both models count toward one spending limit, and the report shows what each of them used. On a small project most of the cost is the deeper checks, so two models save the most on a large one.
- **Thinking longer:** `ANTHROPIC_FILE_EFFORT=high` makes a Claude model think harder about each single file. That costs more than the estimate says.
- **Bundle AI mode** uses the first model only. Fix plans use the second one when the server has one.

### Measuring a model

Run `clarix eval` in `backend/` to see how well a model does. It has 12 small applications with a known mistake and the same 12 without it. In 7 of them the mistake shows only when files are compared, and in 5 it is inside one file, which is what the model for single files has to find. It prints how many mistakes were found and how many correct ones were wrongly reported. `--deep-model` tries two models. It first shows the estimated cost, and sends nothing without `--yes`. The samples are in the source code, not in the Docker image.

Measured on 2026-12-28, with one run for each setup:

| | Haiku 5.5 | Sonnet 5.6 | Haiku 5.5 and Sonnet 5.6 |
|---|---|---|---|
| Mistakes found | 12 of 12 | 12 of 12 | 11 of 11 reviewed |
| Correct samples wrongly reported | 4 of 12 | 2 of 12 | 2 of 10 reviewed |
| Cost | $0.18 | $1.87 | $1.51, stopped by its spending limit |

Both models found every mistake, so these samples do not show whether Sonnet finds more. Haiku reported about 2.5 times as many other things in the correct samples. The wrongly reported samples had real weaknesses besides the planted mistake. Those are corrected since then, and the samples have not been run with a real AI again. Small samples also say little about a large project.

`eval` prints other findings with their text, so that you can judge them, and `--output` saves all of them.

### AI review of a large project

- The AI reads application code only, files with the worst security findings first. Tests, documentation and JSON or XML files are left to the rules and scanners, unless you turn them on in **Analysis Settings**.
- A scan sends at most **Max Files** files. The report then shows how many application files are left and what each model would cost for them. **Review the rest** continues with the model and the spending limit you choose. The costs are estimates.
- With a spending limit, the scan stops asking the AI once it has cost that much. Requests that are already running still finish, so it can end slightly above the limit.
- Long files are sent in parts. When a reply is too long, Clarix asks again about each half. A file counts as reviewed only when all of it was.

### Resuming a scan

A scan that was cancelled, failed, or stopped with the server shows a **Resume** button, and so does a finished scan with failed AI reviews. Resuming reads the code again and repeats the static rules, but only sends the AI files that have no saved reply or have changed. Replies are kept for a week.

Your API key and GitHub token are never saved. Enter them again in **Analysis Settings** before resuming, unless they are set on the server.

If the scan uses AI, Clarix first shows the estimated cost and lets you set a spending limit for this run. The estimate is for what is left, or, when the scan never finished, for everything, based on the scan before it.

### Scan API

| | |
|---|---|
| `POST /api/scans` | Start a scan (same body as `/api/analyze`) |
| `GET /api/scans` | List scans |
| `GET /api/scans/{id}` | Status and progress |
| `GET /api/scans/{id}/report` | Latest report |
| `POST /api/scans/{id}/resume` | Resume; send `api_key` and `github_pat` if the server has none. If the scan uses AI, send `confirm_cost: true`, and optionally `max_cost_usd` |
| `GET /api/scans/{id}/resume` | Whether resuming uses AI, and what it would cost |
| `GET /api/scans/{id}/ai-review` | How many application files the AI has read, and what the rest would cost with each model |
| `POST /api/scans/{id}/ai-review` | Review the rest; send `llm_provider` and optionally `llm_model`, `llm_deep_model`, `max_cost_usd` and `api_key` |
| `GET /api/updates` | The last check for newer frameworks, rules and scanners; `POST /api/updates/check` looks now |
| `GET /api/frameworks` | The compliance frameworks, their editions and what is coming |
| `GET /api/scans/{id}/plan` | Fix plan; `?framework=pci` narrows it, and `/plan.md` is the text version |
| `POST /api/scans/{id}/plan` | Write the steps with AI; send `framework`, `llm_provider` and `api_key` |
| `POST /api/scans/{id}/rescan` | Scan the same code again as a new scan. If the scan uses AI, send `confirm_cost: true`, and optionally `max_cost_usd`, or send `without_ai: true` |
| `GET /api/scans/{id}/rescan` | Whether scanning again uses AI, and what it would cost |
| `GET /api/scans/{id}/comparison` | Changes since the scan before, or since `?baseline={id}` |
| `GET /api/scans/{id}/audit-report` | Report on the scan; `format` is `html`, `pdf` or `docx`, and `detail` is `serious` or `all` (PDF and Word). Also takes `baseline` and `framework` |
| `GET, POST /api/scans/{id}/false-positives` | Marks for this code; send `file`, `rule_id`, `description` and `reason` to add one, with `line_hash` for one of several lines or `scope: "file"` for the whole file |
| `GET /api/projects` | Projects, with their open findings |
| `PATCH, DELETE /api/projects/{id}` | Rename (send `name`), or delete with all scans and history |
| `POST /api/projects/{id}/join` | Move the project `other_id` into this one. This cannot be undone |
| `GET /api/projects/{id}/history` | What became of every finding; `start` and `end` take a date or a label |
| `GET /api/projects/{id}/report` | Lifetime report; `format` is `html`, `docx`, `csv` or `json`, and `start` and `end` as above |
| `POST /api/projects/{id}/findings/{finding}/decisions` | Send `decision`, `reason`, `person`, and `owner` and `until` for an accepted risk |
| `PUT /api/projects/{id}/scans/{n}/label` | Name a scan; send `label` |
| `GET, POST /api/scans/{id}/load-tests` | Load tests; send `urls` and optionally `users`, `seconds`, `max_p95_ms`, `max_error_percent`, `headers` |
| `POST /api/scans/{id}/cancel` | Stop |
| `DELETE /api/scans/{id}` | Delete the scan and its report. The history stays |

---

## ⌨️ CLI

Install from a local checkout:
```bash
pip install -e .
clarix scan ./src --format sarif --severity-threshold high --output results.sarif

# Leave files out (.gitignore-style, repeatable); the report lists them as not scanned
clarix scan ./src --exclude "tests/" --exclude "*.md"

# Plan, fix, rescan, report
clarix scan ./src --format json -o before.json
clarix plan before.json --framework hipaa -o plan.md    # add --ai for specific steps
clarix scan ./src --format json -o after.json --baseline before.json
clarix compare before.json after.json                   # exit code 1 when something is new
clarix audit after.json --baseline before.json --framework hipaa -o audit.html
clarix audit after.json --format pdf -o report.pdf            # or docx; --detail all describes every finding

# Keep a history: store each scan, then see what became of every finding
clarix scan ./src --save --label v2.4
clarix history                                          # all projects
clarix history src
clarix report src --lifetime --from v2.3 --to v2.4 --format html -o lifetime.html
clarix import before.json --project src                 # add a report that was saved earlier
clarix decisions import decisions.csv --project src     # shows what it would record; --apply records it

# Load test your running app; exit code 1 when it is slower than the limits
clarix load http://localhost:3000/ --users 1,10,50 --max-p95 500 --format json -o load.json
clarix audit after.json --load-test load.json -o audit.html

# Try the AI review on samples with a known answer (costs money; without --yes it only shows the estimate)
clarix eval
clarix eval --yes --max-cost 3
clarix eval --model claude-haiku-5-5 --deep-model claude-sonnet-5-6 --yes --max-cost 3

# Or without installing
python -m clarix_cli scan ./src --format text

# List rules (filterable by scanner)
clarix rules --scanner owasp

# List the compliance frameworks, and also check an older edition
clarix frameworks
clarix scan ./src --framework owasp-2021

# Look for newer frameworks, rules and scanners
clarix frameworks --check
clarix scanners --check
```

| | |
|---|---|
| **Subcommands** | `scan`, `plan`, `compare`, `audit`, `import`, `history`, `decisions`, `report`, `eval`, `load`, `scanners`, `frameworks`, `rules`, `version` |
| **Output formats** | `text`, `json`, `sarif` |
| **Exit codes** | `0` clean · `1` findings at/above threshold · `2` usage error · `3` scan error |

`--save` stores the scan in `DATA_DIR`, where the web app shows it too. Clarix in Docker has its own `DATA_DIR`, so scans saved outside it do not show up there.

A decisions file has the columns `file`, `line`, `rule`, `description`, `decision`, `reason`, `decided_by`, `date`, `owner` and `until`. A decision is `false_positive`, `accepted_risk`, `not_applicable`, `fixed`, `reopened` or `note`. Each row needs a rule or a description, and has to match exactly one finding. The others are listed and not used. The easiest start is `clarix report PROJECT --format csv`, which has the same columns: fill in the rows you decided about.

PDF and Word files need a few more packages: `pip install -e '.[reports]'`. The Docker image has them.

---

## 🐳 Docker

Production in one command:
```bash
cp backend/.env.example backend/.env  # add your keys
docker-compose up --build
```

| Service  | URL                    |
|----------|------------------------|
| Frontend | http://localhost:3000  |
| Backend  | http://localhost:8000  |

Both ports are open to your own machine only. To scan local folders, mount them as described in `docker-compose.yml`.

The image is **dual-mode**: `clarix` runs the API by default; `clarix scan|scanners|rules|version` runs the CLI. It includes all the external scanners.

### One-shot CLI via Docker
```bash
# SARIF report from a local folder
docker run --rm -v $(pwd):/src aengelicc/clarix scan /src --format sarif --output /src/scan.sarif

# List built-in rules for the OWASP scanner
docker run --rm aengelicc/clarix rules --scanner owasp
```

---

## 🪝 Pre-commit hook

Add to your project's `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/aengelicc/clarix
    rev: v1.0.0
    hooks:
      - id: clarix-scan
        args: ['--severity-threshold', 'low', '--fail-on', 'high']
```

Requires the `clarix` CLI on `PATH` (or override `language` / `additional_dependencies` in your hook config).

---

## ⚙️ Configuration

All backend config lives in `backend/.env`:

| Variable             | Default                    | Description                              |
|----------------------|----------------------------|------------------------------------------|
| `LLM_PROVIDER`       | `anthropic`                | `anthropic` or `openai`. Before December 2026 the default was `openai`, so set it if you only have an OpenAI key |
| `ANTHROPIC_API_KEY`  | —                          | Required for LLM analysis with Claude    |
| `ANTHROPIC_MODEL`    | `claude-sonnet-5-6`        | Claude model ID                          |
| `ANTHROPIC_DEEP_MODEL` | —                        | A second Claude model for the deeper checks and fix plans. When empty, the model above does everything |
| `ANTHROPIC_FILE_EFFORT` | —                       | How hard Claude thinks about each single file: `low`, `medium`, `high`, `xhigh` or `max`. When empty, the model's default. Not for Claude Haiku 4.5 |
| `OPENAI_API_KEY`     | —                          | Required for LLM analysis with GPT       |
| `OPENAI_MODEL`       | `gpt-4o`                   | OpenAI model ID                          |
| `OPENAI_DEEP_MODEL`  | —                          | The same as `ANTHROPIC_DEEP_MODEL`, for OpenAI |
| `GITHUB_PAT`         | —                          | Personal access token for private repos  |
| `MAX_FILES`          | `100`                      | Most files sent for AI review            |
| `MAX_FILE_SIZE_KB`   | `500`                      | Largest file sent for AI review          |
| `MAX_FILE_TOKENS`    | `8000`                     | Longer files are sent to the AI in parts of this size |
| `AI_REPLY_TOKENS`    | `16000`                    | Longest AI reply, from 1000 to 21000     |
| `MAX_STATIC_FILE_SIZE_KB` | `5120`                | Largest file the static rules scan       |
| `SCANNERS`           | `all`                      | External scanners to run: `all`, `none`, or a list such as `bandit,gitleaks` |
| `SCANNER_TIMEOUT_SECONDS` | `900`                 | Longest that one external scanner may run |
| `OSV_OFFLINE`        | `false`                    | Look dependencies up in a downloaded copy of the OSV databases, so that package names are not sent to api.osv.dev |
| `UPDATE_CHECK`       | `true`                     | Look once a day for newer frameworks, rules and scanners while the app is open |
| `AI_CONCURRENCY`     | `4`                        | Files sent to the AI at the same time. Lower it if you hit rate limits |
| `CROSS_FILE_CONTEXT_ENABLED` | `true`             | Send the start of imported files, the access checks of routes and the lines that call a file along with it |
| `CROSS_FILE_CONTEXT_MAX_TOKENS` | `2000`          | Most tokens of imported code for each file |
| `CROSS_FILE_REVIEW_ENABLED` | `true`              | Compare related code, take a second look, and check earlier AI findings |
| `TOPIC_REVIEW_TOKENS` | `30000`                   | Code for each topic, and for each question about the design |
| `SECOND_LOOK_MAX_FINDINGS` | `50`                 | Most critical and high findings that get a second look |
| `OLD_FINDINGS_MAX_COST_USD` | `2.00`              | Most that checking earlier AI findings may cost in one scan, by estimate |
| `OLD_FINDINGS_MAX`   | —                          | Most earlier AI findings to check in one scan. `0` turns the check off. When the price of the model is not known, this is 100 |
| `PLAN_TASKS_PER_REQUEST` | `8`                    | Problems sent to the AI in one request for a fix plan |
| `PLAN_MAX_REQUESTS`  | `5`                        | Most AI requests for one plan; problems beyond that keep the built-in advice |
| `MAX_CONCURRENT_SCANS` | `2`                      | Scans that run at the same time; others wait |
| `LOAD_TEST_HOSTS`    | —                          | Comma-separated hosts that load tests may go to. When empty, people on this machine can test apps on this machine |
| `LOAD_TEST_MAX_USERS` | `200`                     | Most simulated users in a load test |
| `DATA_DIR`           | `~/.clarix`                | Scans, reports, AI replies, rule changes and false-positive marks. Reports quote source code, so keep it private |
| `LLM_CACHE_ENABLED`  | `true`                     | Save AI replies. When off, resuming a scan pays for every file again |
| `API_SECRET_TOKEN`   | —                          | Access token; required to accept requests from other machines |
| `ALLOW_UNAUTHENTICATED` | `false`                 | Accept requests without a token when the port is only reachable from this machine |
| `ALLOWED_LOCAL_PATHS` | —                         | Comma-separated folders that may be scanned. Needed for callers on other machines |
| `ALLOWED_GIT_HOSTS`  | `github.com,gitlab.com,bitbucket.org` | Hosts that repositories may be cloned from |
| `GITHUB_TOKEN_HOSTS` | `github.com`               | Hosts the GitHub token is sent to (add your GitHub Enterprise host here and above) |

Static rules run on every source file, whatever the AI limits are.

Run a single server process for each `DATA_DIR`. A second one, including `uvicorn --workers 2`, refuses to start.

### What a report covers

Every report has a **coverage** section that lists files that were not scanned, rules that were off or timed out, and files where AI review failed. It also names the files that a scanner could not parse. A compliance entry shows one of:

| Status | Meaning |
|---|---|
| `fail` | At least one finding |
| `no_findings` | Every mapped rule and scanner ran on every source file and found nothing |
| `incomplete` | Nothing found, but some rules or files were not checked |
| `not_checked` | No enabled rule or scanner that ran maps to this control |

None of these means "compliant". Dependency folders, hidden files and files in `.gitignore` are left out by default, and the report lists the folders and counts the files.

In a git checkout, what git tracks is part of the project:

- A tracked file is scanned even when `.gitignore` names it, and so is a tracked program in a hidden folder such as `.github/scripts`.
- Folders named `build`, `dist`, `env`, `target`, `vendor` or `coverage` are skipped. When one holds tracked source code, the report names it, and no control shows `no_findings`. The same goes for source files of a type that Clarix does not read, such as `.lua`.

### Severity

When an external scanner reports a problem, its severity counts. A built-in rule only matches text, so on its own it gives at most high. Secrets with a known format, such as an AWS key, stay critical. Severities that you set yourself for a rule are kept, but a scanner that reports the same problem still decides.

### Risk score

The worst security finding sets where the score starts: 75 for critical, 50 for high, 25 for medium, 1 for low, and 0 when there are none. More findings at that level raise it, but never into the next range. Performance and architecture findings do not count.

Only the application counts. Findings in tests (such as `tests/` or `*.test.js`) and in documentation (`docs/`, `*.md`, `*.rst`) are listed separately. They do not change the score, the compliance results or the fix plan. Check possible secrets there anyway, because a real one is exposed wherever it is.

### Access

Without `API_SECRET_TOKEN`, the API only answers requests from the machine it runs on. To open it to other machines, set `API_SECRET_TOKEN`, serve it over HTTPS, and enter the token under **Analysis Settings → Server Access Token** in the web UI.

---

## 🔎 External scanners

| Scanner | Checks | License | macOS | Windows | Linux |
|---|---|---|---|---|---|
| [Bandit](https://github.com/PyCQA/bandit) | Python code | Apache-2.0 | included | included | included |
| [njsscan](https://github.com/ajinabraham/njsscan) | JavaScript and TypeScript code | LGPL-3.0 | `pipx install njsscan --include-deps` | same | same |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets | MIT | `brew install gitleaks` | `winget install Gitleaks.Gitleaks` | `brew`, or a [release](https://github.com/gitleaks/gitleaks/releases) |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Dependencies with known vulnerabilities | Apache-2.0 | `brew install osv-scanner` | `winget install Google.OSVScanner` | `brew`, or a [release](https://github.com/google/osv-scanner/releases) |
| [Checkov](https://github.com/bridgecrewio/checkov) | Terraform, CloudFormation, Kubernetes, Dockerfiles, CI workflows | Apache-2.0 | `pipx install checkov` | same | same |
| [Ruff](https://github.com/astral-sh/ruff) | Blocking calls in async Python, complex functions | MIT | included | included | included |
| [Oxlint](https://github.com/oxc-project/oxc) | Slow patterns and complex functions in JavaScript and TypeScript | MIT | `npm install -g oxlint` | same | same |
| Code map | Imports between files, queries in loops | part of Clarix | included | included | included |
| Route table | Web routes without an access check | part of Clarix | included | included | included |
| AI code checks | How the application uses AI models | part of Clarix | included | included | included |

Clarix runs each one as a separate program and uses whichever it finds on `PATH`. The Docker image has all of them. When one is missing or fails, the scan still finishes, the report says so, and the controls it would have checked are never shown as `no_findings`.

- When several tools report the same problem on the same line, the report shows it once and names the others.
- Scanner settings and "ignore this line" comments in the scanned code are not honored, so a repository cannot hide its own findings. Mark false positives in Clarix, or use `--exclude`.
- Links, dependency folders, and files in `.gitignore` that git does not track are not scanned. Git history is not scanned for secrets.
- Code stays on your machine. OSV-Scanner sends package names and versions to api.osv.dev unless `OSV_OFFLINE=true`.
- Run fewer of them with `clarix scan --scanners bandit,gitleaks`, or none with `--scanners none`, for example in a pre-commit hook.

---

## 📋 Compliance frameworks

| Framework | Edition | When it is checked |
|---|---|---|
| HIPAA Security Rule | 2013, still in force | Always |
| PCI DSS | v4.0.1 | Always |
| GDPR | 2016 | Always |
| SOC 2 | 2017 criteria, 2022 points of focus | Always |
| OWASP Top 10 | 2025 | Always |
| CIS Controls | v8.1 | Always |
| OWASP Top 10 for LLM Applications | 2026 | When the application uses an AI library, or when you pick it |
| OWASP Top 10 for Agentic Applications | 2026 | When the application uses an AI library, or when you pick it |
| OWASP Top 10 | 2021 | Only when you pick it |

These were the current editions on 2026-12-29. `clarix frameworks` shows the source of each, the day it was checked, and changes that are coming, such as the proposed new HIPAA rule.

- **Reports keep their edition.** A report from an earlier version of Clarix still opens with the names and controls it was made with. A comparison says when the two scans used different editions.
- **Controls that Clarix cannot check** are shown as `not_checked`, with the reason. No findings for a control does not prove that it is met.
- **A new edition** is a new file in `backend/app/data/frameworks/`, with its controls and which problem belongs to which control. The older file stays with `"current": false`, so older reports keep working.

### Is there something newer?

**Manage security rules** shows whether there are newer frameworks, rules and scanners. The app looks once a day while it is open, and the start page says when there is something. `clarix frameworks --check` and `clarix scanners --check` look right away, and exit with 1 when something is newer.

It only looks. Editions, rules and scanners change when you update Clarix or a scanner, never by themselves and never during a scan. A new edition of a framework is more than a download: its controls, and often new checks, have to be added to Clarix first. Until then, the check tells you that it exists.

| What | Where it looks |
|---|---|
| Rules and framework files | The list of changes of the newest Clarix on GitHub |
| HIPAA | New rules and proposals for 45 CFR 164 in the US Federal Register |
| PCI DSS, CIS Controls, OWASP | The edition that is named on the publisher's page |
| GDPR, SOC 2 | Not possible, because there is no list that a program can read. It shows the day a person last compared them |
| Scanners | PyPI, npm and GitHub: the newest version, next to yours and the one that Clarix is tested with |

A page that cannot be read, or that no longer names an edition, is shown as not checked, never as up to date. Without a network everything else works as before. The requests say nothing about your projects. `UPDATE_CHECK=false` stops the daily look.

When you change a rule or a framework file, add a version to `backend/app/data/changes.json`. A test fails until you do, and says which digest to enter.

### Checks for applications that use AI

These run without an AI key. They look at Python code for:

- a model's reply that runs as code, a command or SQL, or goes into a page as HTML
- text from a user in the system prompt, and secrets in a prompt
- tools that change something without asking a person, and access decided by a model's reply
- requests without a limit on the reply, models downloaded without a fixed version, and downloaded models that may run their own code

They follow a value through variables, functions and imported files. They do not follow it through a database or the attributes of an object, and say nothing when they are unsure, so a clean result is not proof. In other languages Clarix only notices that an AI library is used, and shows the controls that these checks would cover as not fully checked.

---

## 🛡️ Rules

Clarix ships with **159 built-in rules** spanning Security, HIPAA, PCI DSS v4.0.1, GDPR, SOC 2, OWASP Top 10:2025, and CIS Controls v8.1.

Open **Manage security rules** from the home screen to:

- ✅ **Enable / disable** individual rules, or bulk-toggle all on/off
- ✏️ **Edit** any rule's pattern, severity, or description
- ➕ **Add** custom regex rules scoped to a specific scanner and language
- 🗑️ **Delete** rules you don't need

Your changes and your own rules are saved in `DATA_DIR/rules.json`. The built-in rules in `backend/app/data/rules.json` are never written to, so updates to Clarix keep both.

---

## 🗂️ Project Structure

```
clarix/
├── backend/
│   ├── app/
│   │   ├── api/           # REST endpoints
│   │   ├── core/          # Pydantic models & config
│   │   ├── data/          # built-in rules, compliance frameworks and scanner versions
│   │   └── services/      # Ingestion, LLM, scanners, rules store
│   ├── clarix_cli/        # `clarix scan|rules|version` entrypoint
│   ├── tests/
│   ├── requirements.txt
│   └── .env.example
│
└── frontend/
    ├── src/
    │   ├── components/    # Dashboard, RulesManager, InputForm, …
    │   └── hooks/         # useScans, useRules
    └── package.json
```

---

## 🤝 Contributing

PRs welcome. The codebase is ~85% typed, ruff-enforced, and mypy-checked in CI.

```bash
# Backend dev setup
cd backend
pip install -r requirements.txt   # Clarix itself, plus pytest and mypy
pre-commit install
pre-commit run --all-files
pytest -v
```

### New versions of the scanners and other parts

Dependabot opens at most two pull requests a week (`.github/dependabot.yml`), and a person merges them:

| Pull request | What it raises |
|---|---|
| `scanners` | The external scanners, Vegeta and the images in `backend/Dockerfile` |
| `other-parts` | The Python packages in `backend/constraints.txt`, the packages of the web app, and the GitHub Actions |

- **Scanner versions** are in `backend/app/data/scanners/`. The Docker image installs from there, and the app shows them as the tested versions.
- **The check "Scanner trial"** builds the Docker image for every pull request and runs the scanners in it on sample code. It fails when Clarix can no longer read a report or a finding is missing. To run it yourself, see `backend/tests/scanner_trial.py`.
- **Raised by hand:** Python and the major version of Node, and major versions of the packages of the web app.

Please open an issue before non-trivial changes — happy to discuss the design first.

---

## 📄 License

[MIT](LICENSE) © 2026 Aengelicc

---

<div align="center">
<sub>Built with 🛡️ for developers who'd rather catch secrets before deploy.</sub>
<br/><br/>
<sub>💡 Sharing the repo? Upload <code>docs/img/banner.png</code> as the social preview in <em>Settings → General → Social preview</em> (1280×640 crop).</sub>
</div>
