# Security model

DispatchAgentGuard implements four independent layers between an agent's intent and your production systems.

## Layer 1 — Registered identity

Every agent binds to a registered **AIAGENT** RSID under a CITIZEN or INSTITUTION governor. Unregistered agents and non-AIAGENT identity classes receive `403`. Suspend/revoke/rotate-key controls take effect in under a second.

## Layer 2 — Workload tokens

`agwrk.` tokens are short-lived (30s–15m) proof-of-possession credentials minted per agent runtime via `mintWorkloadToken()`.

## Layer 3 — Ed25519 request signatures

Every call is signed over a canonical payload covering tool name, arguments, actor, environment, session, timestamp, nonce, method, and full path. The server recomputes the payload hash and verifies the signature — tampering or replay fails.

```ts
// The SDK handles all of this; you never sign manually.
const guard = DispatchAgentGuard.fromEnv();
```

## Layer 4 — Deterministic policy

Rules evaluate tool patterns, argument thresholds, conditions, deny-lists, and built-in destructive-pattern guards in <15ms. Three-state routing: `ALLOW`, `DENY`, `REQUIRE_APPROVAL`. Production fails closed.

## Audit & proof

- **Hash-chained ledger** — every decision committed with `prev_event_hash` + SHA-256 event hash; `verifyAuditChain()` recomputes it.
- **Ed25519 attestations** — short-lived receipts bound to the exact payload hash on ALLOW.
- **Settlement mandates** — scoped `agpay` tokens for approved payment actions.
- **SOC 2 export** — `exportAudit('soc2')` produces a compliance-ready bundle.

## Runtime portability

ESM + CJS bundles, TypeScript declarations, zero runtime dependencies. Signing uses `node:crypto` when present, WebCrypto (`crypto.subtle`) otherwise — Node 18+, edge, Deno, Bun, browsers.

## Key handling rules

- `agk_live_` keys and the agent's Ed25519 identity key are **server-side only** — never ship to browsers or agent memory.
- Upstream secrets (Stripe, DB) never enter the agent — they are injected post-approval via `env:` credential bindings.
- Governor actions (`decideApproval`, `rollbackPolicy`) require a portal session JWT; agent keys cannot perform them.
