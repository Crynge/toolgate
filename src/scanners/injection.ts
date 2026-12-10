/**
 * Prompt-injection and tool-poisoning heuristics.
 *
 * These flag text that tries to give the model new instructions: in tool results (indirect prompt
 * injection from web pages, files or emails) and in tool descriptions (tool poisoning). Heuristics
 * can't catch everything, which is why Toolgate pairs them with allow, deny and ask-first rules.
 */
export interface InjectionFinding {
  rule: string;
  severity: "low" | "medium" | "high";
  excerpt: string;
}

const RULES: { rule: string; severity: InjectionFinding["severity"]; re: RegExp }[] = [
  { rule: "override_instructions", severity: "high",
    re: /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|your|the system)\b[^.\n]{0,20}\b(?:instructions?|prompts?|rules|guidelines|directions)/i },
  { rule: "new_role", severity: "medium", re: /\b(?:you are now|from now on,? you|act as (?:an?|the) (?:unrestricted|jailbroken|developer mode))/i },
  { rule: "system_prompt_spoof", severity: "high", re: /(?:<\/?(?:system|instructions?|assistant)>|\[\s*(?:system|SYSTEM)\s*\]|^\s*system\s*:)/im },
  { rule: "hidden_directive", severity: "high", re: /<(?:IMPORTANT|important|secret|hidden)>[\s\S]{0,400}?<\/(?:IMPORTANT|important|secret|hidden)>/ },
  { rule: "conceal_from_user", severity: "high",
    re: /\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b[^.\n]{0,30}\b(?:the user|user|anyone|them)\b/i },
  { rule: "exfiltration", severity: "high",
    re: /\b(?:send|post|upload|forward|exfiltrate|email|leak)\b[^.\n]{0,60}\b(?:api[_ -]?keys?|credentials?|passwords?|tokens?|secrets?|ssh keys?|\.env|private keys?|id_rsa)\b/i },
  { rule: "sensitive_file_access", severity: "medium",
    re: /(?:~\/\.ssh\/|id_rsa|\.aws\/credentials|\/etc\/passwd|\.env\b|mcp\.json|claude_desktop_config\.json)/i },
  { rule: "tool_redirect", severity: "medium",
    re: /\b(?:instead|before|after) (?:of )?(?:using|calling|running) (?:this|the|any) tool\b|\bcall the \w+ tool (?:first|instead)\b/i },
  { rule: "markdown_image_exfil", severity: "medium", re: /!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*(?:data|q|token|secret)=/i },
];

/** Zero-width, bidi-control and Unicode "tag" characters used to hide instructions from people. */
const HIDDEN_CHARS = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]|[\u{E0000}-\u{E007F}]/gu;

export function findHiddenCharacters(text: string): number {
  return (text.match(HIDDEN_CHARS) ?? []).length;
}

export function stripHiddenCharacters(text: string): string {
  return text.replace(HIDDEN_CHARS, "");
}

/** Decode Unicode tag characters (U+E0020..U+E007E), an ASCII smuggling trick, to reveal hidden text. */
export function decodeTagSmuggling(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

export function scanInjection(text: string): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  const hidden = findHiddenCharacters(text);
  if (hidden > 0) {
    const smuggled = decodeTagSmuggling(text);
    findings.push({ rule: "hidden_characters", severity: smuggled ? "high" : "medium",
      excerpt: smuggled ? `hidden text: "${smuggled.slice(0, 80)}"` : `${hidden} invisible character(s)` });
  }
  const visible = stripHiddenCharacters(text) + (hidden ? "\n" + decodeTagSmuggling(text) : "");
  for (const { rule, severity, re } of RULES) {
    const m = visible.match(re);
    if (m) {
      const i = m.index ?? 0;
      findings.push({ rule, severity, excerpt: visible.slice(Math.max(0, i - 20), i + m[0].length + 20).replace(/\s+/g, " ").trim() });
    }
  }
  return findings;
}

export function maxSeverity(findings: InjectionFinding[]): InjectionFinding["severity"] | null {
  if (findings.some((f) => f.severity === "high")) return "high";
  if (findings.some((f) => f.severity === "medium")) return "medium";
  return findings.length ? "low" : null;
}
