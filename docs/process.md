# How the file triage works

Proof of concept in a local Tracecat 1.6.0 lab, December 2026.

## Flow
```
file -> webhook -> intake check -> case -> extract indicators -> VirusTotal + URLhaus -> fixed rules
                                                                                            |
        +----------------------------------+-----------------------------------------------+
        |                                  |                                               |
  clearly malicious                 unreadable file,                       everything else, including files
  (no AI)                           failed lookup or                       the rules would clear
        |                           nothing to look up                                     |
        |                                  |                              AI agent -> code checks the answer
        |                                  |                                               |
        +----------------------------------+-----------------------------------------------+
                                           |
                             summary and priority on the case
                                           |
                    malicious or suspicious: a person approves or rejects
                                           |
                            approved: indicators go to the blocklist
```

## Who decides what
| Part | Can | Cannot |
|---|---|---|
| Fixed rules | Label a file malicious; send a case to a person | Call a file benign alone, because they never read its text |
| AI agent | Label a file suspicious or malicious; agree that a file is benign | Clear a file the rules did not clear, use tools, reach the internet, block anything |
| Checker code | Replace the agent's answer with `needs_review` | Raise or change a verdict in any other way |
| Person | Approve or reject a block; change any label | |

## Verdicts
| Verdict | Meaning | Priority |
|---|---|---|
| malicious | 10+ detections or an exact URLhaus match, or the agent cites a detection or listing | high |
| suspicious | Warning signs without strong confirmation | medium |
| needs_review | Unknown, contradictory or failed; a person decides | medium |
| benign | The rules cleared every indicator **and** the agent found no concern in the text | low |

## Design choices
- **Code does the lookups, not the agent.** The agent weighs stored evidence, so text in a file cannot make it call a tool.
- **File content is untrusted.** It is JSON encoded, labeled as data, and never read by the routing rules.
- **Every claim needs a citation.** The checker rejects answers that cite a result that does not exist or that failed.
- **Failures go to a person.** A case starts as `needs_review` and stays there unless a later step settles it.
- **Second look at clean files.** A scam can contain only clean links. The rules cannot see that; the agent can.
- **Approval must come from a person.** Tracecat records who made each change. Only a change made directly by a
  signed-in user counts, so an MCP client using that user's account cannot approve.

## What is needed to rebuild it
| Item | Name |
|---|---|
| Workspace secrets | `virustotal` (`VIRUSTOTAL_API_KEY`), `abusech` (`ABUSECH_API_KEY`) |
| Organization setting | Anthropic API key, with `claude-haiku-5-5` enabled for the workspace |
| Workspace variable | `triage`, key `lookup_mode`: `mock` or `live` |
| Tables | `mock_lookups`, `lookup_cache`, `blocklist` |
| Case fields | `triage_route`, `triage_verdict`, `human_decision` (pending, approve, reject) |
| Case tag | `awaiting-approval` |
| Agent preset | `file-triage-analyst`, from `agents/file_triage_analyst.json` |
| Schedule | "Case approval" every minute |

The workflow files do not create these items, and a clean rebuild from this list has not been tested.
In the lab, Tracecat also ran with its nsjail sandbox on and the agent's built-in shell, file and web tools blocked.
See [`getting-started`](../getting-started/README.md) for the setup.

## Known limits
- "No detections" is not proof that an address is safe. A log with only undetected addresses is called benign.
- The checker confirms that a cited result exists, not that the claim describes it correctly.
- The agent is not fully consistent: the same file can come back suspicious once and malicious the next time.
- VirusTotal's free limit is 4 lookups a minute, and pacing is not shared between cases. Space live batches.
- "Blocking" adds a row to a Tracecat table. No firewall or mail gateway is connected.
- Tracecat's own case tasks, case triggers and agent approvals are paid features, so approval uses a tag, a field and a
  one-minute schedule.
