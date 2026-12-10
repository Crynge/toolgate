/** The policy `toolgate init` writes. Safe defaults: reads are allowed, writes ask, dangerous calls are denied. */
export const STARTER_POLICY = `# Toolgate policy. Rules are checked top to bottom; the first match wins.
# Docs: https://github.com/Crynge/toolgate/blob/main/docs/policy.md
version: 1

# What happens to a call no rule matches: allow, deny or ask.
default_action: ask

rules:
  # Never let an agent read keys or credentials, wherever they live.
  - name: protect-secrets
    tool: "*"
    action: deny
    reason: credential files are off limits
    when:
      path: { matches: "(\\\\.ssh/|\\\\.aws/|\\\\.env$|id_rsa|\\\\.pem$|credentials)" }

  # Reading inside the project is fine.
  - name: read-project
    tool: ["read_file", "read_text_file", "list_directory", "search_files", "get_file_info"]
    action: allow
    when:
      path: { prefix: "/workspace/" }

  # Writes and moves need a person to approve them.
  - name: writes-ask
    tool: ["write_file", "edit_file", "move_file", "create_directory"]
    action: ask
    reason: file changes need approval

  # Shell access is never automatic.
  - name: no-shell
    tool: ["*exec*", "*shell*", "run_command", "bash"]
    action: deny
    reason: shell commands are disabled by policy

rate_limits:
  - tool: "*"
    max: 60
    per_seconds: 60

scanning:
  secrets_in_arguments: ask      # off | warn | ask | block
  secrets_in_results: redact     # off | warn | redact | block
  injection_in_results: warn     # off | warn | redact | block
  injection_in_descriptions: block
  pin_tools: true                # withhold tools whose definition changes later

approvals:
  timeout_seconds: 120
  on_timeout: deny               # allow | deny
  port: 7311
  # webhook_url: https://hooks.example.com/toolgate

audit:
  path: .toolgate/audit.jsonl
  log_arguments: true            # secrets are redacted before logging
`;
