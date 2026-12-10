# Architecture

```mermaid
flowchart LR
  C[MCP client<br/>Claude, Cursor, an agent] -- stdio JSON-RPC --> G
  subgraph G[Toolgate]
    direction TB
    P[Policy engine<br/>first match wins] --> A{allow / ask / deny}
    A -- ask --> W[Approval page<br/>+ webhook]
    S[Scanners<br/>secrets, injection, hidden text]
    N[Tool pins<br/>lockfile]
    L[(Audit log<br/>JSONL)]
  end
  G -- stdio JSON-RPC --> M[MCP server<br/>child process]
```

## Request path

1. The client sends `tools/call`. Toolgate checks pins (was this tool's definition changed?), rate limits, and the policy. Secrets in the arguments can upgrade an `allow` to `ask` or `deny`.
2. `deny` answers the client straight away with an `isError` result that starts with `Blocked by Toolgate:` and gives the reason, so the agent can explain or try something else.
3. `ask` waits on the approval broker. Approve forwards the call; deny, timeout or shutdown blocks it.
4. `allow` forwards the call to the server and records it.

## Response path

1. `tools/list` responses lose hidden tools, poisoned tools and tools whose pins changed.
2. `tools/call` results are scanned. Secrets are redacted; injection adds a warning, is stripped, or blocks the result.
3. Every step writes an audit event.

## Modules

| File | Role |
| --- | --- |
| `src/proxy.ts` | `Gateway` (transport-agnostic policy enforcement) and `runStdioProxy` (child process wiring). |
| `src/policy.ts` | Policy parsing, rule evaluation, argument conditions, rate limiter. |
| `src/scanners/` | Secret patterns and prompt-injection heuristics, including Unicode tag smuggling. |
| `src/pinning.ts` | Stable hashing of tool definitions and the pin lockfile. |
| `src/approvals.ts` | Local web approval broker with token auth and webhooks. |
| `src/audit.ts` | Append-only JSONL log and summaries. |
| `src/cli.ts` | `run`, `inspect`, `check`, `scan`, `audit`, `pins`, `init`. |

`Gateway` takes parsed messages and two callbacks, so it can sit behind other transports (HTTP, SSE, in-process) without changes.
