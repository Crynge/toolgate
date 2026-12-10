/**
 * Secret detection. Patterns cover the credentials most often leaked through agent tool calls:
 * cloud keys, LLM provider keys, source-control and chat tokens, private keys and JWTs.
 */
export interface SecretFinding {
  type: string;
  start: number;
  end: number;
  preview: string;
}

interface Pattern {
  type: string;
  re: RegExp;
  /** Optional check to cut false positives. */
  validate?: (match: string) => boolean;
}

const PATTERNS: Pattern[] = [
  { type: "private_key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----/g },
  { type: "aws_access_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: "aws_secret_key", re: /\baws(?:_|-)?secret(?:_|-)?access(?:_|-)?key["'\s:=]+[A-Za-z0-9/+=]{40}\b/gi },
  { type: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g },
  { type: "github_pat", re: /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/g },
  { type: "gitlab_token", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { type: "anthropic_key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { type: "openai_key", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g, validate: (m) => !m.startsWith("sk-ant-") },
  { type: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: "slack_token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: "slack_webhook", re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{20,}/g },
  { type: "stripe_key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b/g },
  { type: "twilio_key", re: /\bSK[0-9a-fA-F]{32}\b/g },
  { type: "npm_token", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: "jwt", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: "password_assignment", re: /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']?[^\s"']{8,}["']?/gi },
  { type: "connection_string", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:/@]+:[^\s@/]+@[^\s/]+/gi },
];

export function findSecrets(text: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  for (const { type, re, validate } of PATTERNS) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      const value = m[0];
      if (validate && !validate(value)) continue;
      const start = m.index ?? 0;
      if (findings.some((f) => start >= f.start && start < f.end)) continue;
      findings.push({ type, start, end: start + value.length, preview: mask(value) });
    }
  }
  return findings.sort((a, b) => a.start - b.start);
}

export function mask(value: string): string {
  if (value.length <= 8) return "*".repeat(value.length);
  return `${value.slice(0, 4)}…${value.slice(-2)}`;
}

/** Replace every secret in the text with a typed placeholder. */
export function redactSecrets(text: string): { text: string; findings: SecretFinding[] } {
  const findings = findSecrets(text);
  if (!findings.length) return { text, findings };
  let out = "";
  let cursor = 0;
  for (const f of findings) {
    if (f.start < cursor) continue;
    out += text.slice(cursor, f.start) + `[REDACTED:${f.type}]`;
    cursor = f.end;
  }
  return { text: out + text.slice(cursor), findings };
}
