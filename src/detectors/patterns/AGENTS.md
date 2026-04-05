<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-04-05 | Updated: 2026-04-06 -->

# patterns

## Purpose

Detection pattern definitions organized by category. Each file exports an array of `DetectionPattern` objects with regex, severity, confidence, context words, validators, and recommendations. Aggregated by `index.ts` into a single `allPatterns` array.

## Key Files

| File | Description |
|------|-------------|
| `index.ts` | Aggregates all pattern arrays into `allPatterns` for the regex detector |
| `pii.ts` | PII patterns: email, phone (US/BR/MX/IN/UK/DE/JP), SSN, credit card, passport, DOB, address |
| `secrets.ts` | Secret patterns: API keys (AWS, GitHub, Stripe, OpenAI, etc.), tokens, passwords, private keys |
| `injection.ts` | Prompt injection patterns: system prompt override, jailbreak, role manipulation |
| `hooks.ts` | Hook security patterns: broad PreToolUse, output modification, network exfiltration |
| `mcp.ts` | MCP patterns: server credentials, tool permissions, config exposure |
| `sensitive.ts` | Sensitive data: business strategy, medical info, financial records |
| `auth-security.ts` | Authentication: hardcoded credentials, weak passwords, session tokens |
| `auth-bypass.ts` | Authorization bypass: privilege escalation, RBAC bypass, token manipulation |
| `network-security.ts` | Network: open ports, CORS misconfiguration, unencrypted connections |
| `api-security.ts` | API: rate limiting bypass, mass assignment, BOLA/IDOR |
| `data-exposure.ts` | Data exposure: verbose errors, debug info, stack traces in production |
| `supply-chain.ts` | Supply chain: typosquatting, dependency confusion, malicious packages |
| `llm-security.ts` | LLM-specific: model extraction, training data leakage, adversarial inputs |
| `tool-risk.ts` | Tool risk: dangerous tool combinations, excessive permissions |
| `exception-handling.ts` | Exception handling: caught-and-swallowed errors, missing error boundaries |
| `mobile-security.ts` | Mobile: insecure storage, certificate pinning bypass |
| `rag-poisoning.ts` | RAG poisoning: hidden instructions, role injection markers, exfiltration URLs, repeated emphasis, false authority claims (type: `llm_security`, pattern prefix: `rag-poisoning.`) |

## For AI Agents

### Working In This Directory

- Each pattern file exports a `DetectionPattern[]` array
- `index.ts` re-exports all patterns — add new files there after creating them
- Patterns include `contextWords` for confidence boosting and optional `validator` functions
- Test patterns against fixtures in `test/fixtures/` to verify detection and avoid false positives
- ReDoS safety: `custom-loader.ts` validates custom patterns; built-in patterns should also avoid catastrophic backtracking

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
