# Policy reference

A Toolgate policy is a YAML (or JSON) file. Rules are checked from top to bottom and the **first rule that matches decides**. If no rule matches, `default_action` applies.

```yaml
version: 1
default_action: ask          # allow | deny | ask
rules: [...]
rate_limits: [...]
scanning: {...}
approvals: {...}
audit: {...}
```

## Rules

| Field | Meaning |
| --- | --- |
| `name` | Shown in the audit log and in `toolgate check`. |
| `server` | Glob or list of globs for the server name (`--name`). Omit to match every server. |
| `tool` | Glob or list of globs for the tool name. Omit to match every tool. |
| `action` | `allow`, `deny` or `ask`. |
| `reason` | Text the agent sees when a call is blocked, and that the approver sees. |
| `when` | Conditions on the call's arguments, keyed by dotted path (`path`, `options.recursive`). All must hold. |

Globs use `*` (any run of characters) and `?` (one character) and ignore case.

### Conditions

| Operator | Holds when the argument… |
| --- | --- |
| `equals: x` | equals `x` (deep comparison) |
| `one_of: [a, b]` | equals one of the values |
| `matches: "re"` / `not_matches` | matches (or doesn't match) the regular expression |
| `prefix: "/a"` or `[...]` / `not_prefix` | starts with (or doesn't start with) one of the prefixes |
| `contains` / `not_contains` | contains (or doesn't contain) the text |
| `max_length: n` | is at most `n` characters (objects are measured as JSON) |
| `exists: true/false` | is present / absent |

A condition on a missing argument fails, except `exists: false`.

Absolute paths are normalised before matching, so `/workspace/../etc/passwd` is checked as `/etc/passwd` and can't slip past a `prefix: /workspace/` rule.

### Hidden tools

When every call to a tool would be denied (an unconditional `deny` covers it and no earlier conditional rule could let it through), Toolgate removes the tool from `tools/list`. The agent never sees it, which saves tokens and stops it from trying.

## Rate limits

```yaml
rate_limits:
  - tool: "search_*"
    max: 20
    per_seconds: 60
```

A sliding window per limit. A call over the limit is blocked with a clear message.

## Scanning

| Key | Values | Default | What it does |
| --- | --- | --- | --- |
| `secrets_in_arguments` | off, warn, ask, block | ask | Credentials in a call's arguments. `ask` turns an `allow` into `ask`. |
| `secrets_in_results` | off, warn, redact, block | redact | Credentials in tool output. `redact` replaces them with `[REDACTED:type]`. |
| `injection_in_results` | off, warn, redact, block | warn | Text in tool output that tries to instruct the model. `warn` adds a warning before the result; `redact` also strips hidden Unicode; `block` withholds the result. |
| `injection_in_descriptions` | off, warn, redact, block | block | Tool poisoning. `block` removes the tool from `tools/list`. |
| `pin_tools` | true, false | true | Records a hash of each tool definition and withholds tools that change later. |

## Approvals

```yaml
approvals:
  timeout_seconds: 120
  on_timeout: deny      # allow | deny
  port: 7311
  webhook_url: https://hooks.example.com/toolgate   # optional
```

Calls that need approval wait on a local page at `http://127.0.0.1:<port>/?token=…` (the URL with its token is printed to stderr when Toolgate starts). The page only listens on 127.0.0.1 and every request must carry the random token. If `webhook_url` is set, Toolgate also POSTs `{"type":"toolgate.approval_needed", ...}` there so you can route it to Slack or a phone.

## Audit

```yaml
audit:
  path: .toolgate/audit.jsonl
  log_arguments: true
```

One JSON object per line. Secrets are redacted before arguments are written. Event types: `call`, `result`, `tools_list`, `description_flag`, `result_flag`, `pin_change`.
