# tracecat-lab
A short PoC of the agentic capabilities and use-cases within Tracecat SOAR


https://github.com/user-attachments/assets/69d98ebd-9881-44d9-8194-dadc97f5f328


## Agentic file triage
A submitted file becomes a case. Code looks up its indicators, fixed rules settle the clearly malicious ones, an AI
agent weighs the rest, and a person approves any block.

```mermaid
flowchart TD
    A[File sent to webhook] --> B[Intake check and case]
    B --> C[Extract indicators]
    C --> D[VirusTotal and URLhaus lookups]
    D --> E{Fixed rules}
    E -->|Clearly malicious| H[Summary on the case]
    E -->|Unreadable or failed lookup| H
    E -->|Everything else| F[AI agent]
    F --> G[Code checks the answer]
    G --> H
    H -->|Malicious or suspicious| I{Person approves?}
    I -->|Yes| J[Add to blocklist]
    I -->|No| K[Nothing blocked]
```

**Highlights**
- The agent (Claude Haiku 5.5) has no tools and no internet access. It can flag a file, but cannot clear one alone.
- Code checks every answer. Invented citations and unsupported claims go to a person.
- The agent reads the text, so it catches scams whose links are all clean.
- Approvals made through MCP or by a workflow are refused. Only a person on the case page can approve.

**Result:** 26 of 28 synthetic test files matched the expected verdict. The files, the answer key and the agent's
instructions were developed together, so this shows that the design works, not how accurate it is.
See [test results](docs/test_results.md).

## Contents
| Path | What it is |
|---|---|
| [`docs/process.md`](docs/process.md) | How it works, design choices, rebuild list and known limits |
| [`docs/test_results.md`](docs/test_results.md) | Batch results, repeat runs and failure checks |
| [`workflows/file_triage.yaml`](workflows/file_triage.yaml) | Main workflow |
| [`workflows/case_approval.yaml`](workflows/case_approval.yaml) | Human approval workflow |
| [`agents/file_triage_analyst.json`](agents/file_triage_analyst.json) | Agent instructions and answer format |
| [`getting-started/`](getting-started/README.md) | Set it up yourself, with all source files, tests and sample files |

Built on Tracecat 1.6.0 in a local lab. The workflow files do not include secrets, tables or case fields;
`docs/process.md` lists what to create.
