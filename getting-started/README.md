# Getting started

Set up the file triage lab on your own machine and use it as a starting point.
You need Docker, Python 3 and about an hour.

> The steps come from a working lab on Tracecat 1.6.0, but nobody has rebuilt it from scratch with this guide yet.
> If a step is wrong, please open an issue.

## 1. Start Tracecat
Follow Tracecat's [Docker Compose guide](https://docs.tracecat.com/self-hosting/docker-compose). Then, from the folder
that holds its `docker-compose.yml`, clone this repo **into a folder named `triage-poc`**:

```sh
git clone https://github.com/MohitBallikar/tracecat-lab triage-poc
curl -o triage-poc/deploy/docker-compose.sandbox.yml \
  https://raw.githubusercontent.com/TracecatHQ/tracecat/1.6.0/docker-compose.sandbox.yml
triage-poc/deploy/compose.sh up -d
```

The second file is Tracecat's own sandbox setup. `compose.sh` adds it, and also blocks the agent's built-in shell, file
and web tools. It runs the `executor` container as privileged, so use a lab machine.

The sample files include the harmless EICAR antivirus test string, so your antivirus may flag `fixtures/eicar.txt`.

## 2. Add keys
Enter these in Tracecat, never in a file or a chat.

| Where | Name | Key |
|---|---|---|
| Organization settings, model provider | Anthropic | Your API key; also enable `claude-haiku-5-5` for the workspace |
| Workspace credentials | `virustotal` | `VIRUSTOTAL_API_KEY` |
| Workspace credentials | `abusech` | `ABUSECH_API_KEY`, free from [auth.abuse.ch](https://auth.abuse.ch/) |

The last two are only used for live lookups. Agent runs cost well under a cent per file in our tests.

## 3. Create the tables, fields and workflows
### With an AI assistant, over MCP
Tracecat has an [MCP server](https://docs.tracecat.com/automations/tracecat-mcp), so an assistant can do this step.
That is how this project was built. For Claude Code:

```sh
claude mcp add --transport http tracecat http://localhost/mcp
```

Sign in with `/mcp`, then paste this from inside the `triage-poc` folder:

```text
Set up the file triage lab in my Tracecat workspace. Read getting-started/README.md, section 3, "By hand", and create
everything listed there: the variable, tables, case fields, tag, agent preset and both workflows. Load the rows from
fixtures/mock_lookups.json into mock_lookups. Validate both workflows, but do not publish anything. Then list what you
created and anything that failed.
```

### By hand
| Create | Details |
|---|---|
| Workspace variable `triage` | Key `lookup_mode`, value `mock` |
| Table `mock_lookups` | `key` TEXT, required, unique index; `result` JSONB, required. Rows: `fixtures/mock_lookups.json` |
| Table `lookup_cache` | Same two columns, no rows |
| Table `blocklist` | `indicator` TEXT, required, unique index; `indicator_type`, `evidence`, `case_ref`, `approved_by`, `mode`, all TEXT |
| Case field `triage_verdict` | SELECT: `benign`, `suspicious`, `malicious`, `needs_review` |
| Case field `triage_route` | SELECT: `rule`, `agent`, `person` |
| Case field `human_decision` | SELECT: `pending`, `approve`, `reject` |
| Case tag | `awaiting-approval` |
| Agent preset `file-triage-analyst` | From `agents/file_triage_analyst.json` |
| Two workflows | From `workflows/file_triage.yaml` and `workflows/case_approval.yaml` |

## 4. Turn it on
1. Publish both workflows. Check that "Case approval" has a schedule that runs every minute.
2. Turn on the webhook of the main workflow.
3. Save its URL in `secrets/webhook_url`. The URL contains a secret, and git ignores that folder.

## 5. Try it
```sh
python3 scripts/seed.py fixtures/prompt_injection.txt
```

A case should appear within seconds, marked malicious. Within a minute it asks for approval. Set **Human decision** to
`approve` on the case page, and two indicators are added to `blocklist`.

| To | Run |
|---|---|
| Send every sample file | `python3 scripts/seed.py` |
| Run a unit test suite | `python3 tests/test_lookups.py` (also `intake`, `check_verdict`, `summarize`, `approval`) |
| Run the extraction tests | `pip install pypdf==7.4.0 tldextract==5.4.0`, then `python3 tests/test_extract.py` |
| Use real lookups | Set `triage.lookup_mode` to `live` |
| Send the 28 evaluation files, live | `python3 scripts/seed.py --interval 60 batch/item_*` |

VirusTotal's free plan allows 4 lookups a minute, so keep the 60-second interval. Expected results are in
`fixtures/expected_verdicts.json` (mock lookups) and `batch/expected_verdicts.json` (live lookups, which change over time).

## 6. Make it yours
| Change | Where |
|---|---|
| Detection thresholds | Top of `scripts/decide.py`; `BLOCK_AT` in both `scripts/approval.py` and `scripts/summarize.py` |
| What the agent looks for | `agents/file_triage_analyst.json` |
| What the agent is allowed to conclude | `scripts/check_verdict.py` |
| What approval does | The `add_to_blocklist` step in "Case approval"; swap the table for a real tool |

Each script is the source of one workflow step. Tracecat keeps its own copy, so after you edit a file, paste it into the step:

| Script | Step |
|---|---|
| `intake.py` | `intake_check` |
| `extract.py` | `extract_indicators` |
| `plan_lookups.py` | `plan_lookups` |
| `decide.py` | `decide` |
| `prepare_agent.py` | `prepare_agent` |
| `check_verdict.py` | `check_verdict` |
| `summarize.py` | `build_summary` |
| `approval.py` | `settle`, in "Case approval" |
