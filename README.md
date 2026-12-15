# dispatchagentguard

TypeScript SDK for **The Gate** — the RMIASIN Agent Guardrail & Audit Proxy. Wrap any MCP, OpenAI, Anthropic, Stripe, or database tool call with deterministic policy enforcement, 4-layer AIAGENT identity, human-in-the-loop approvals, Ed25519 action attestation, scoped settlement mandates, and hash-chained audit logging.

## Prerequisites

The Gate only executes for **registered AIAGENT identities** bound to a Gate agent:

1. A CITIZEN (Tier 1+) or INSTITUTION (Tier 2+) governor registers an `AIAGENT` identity on **Governed Entities** — this mints a spec-format RSID (`RAG?…`) and auto-provisions the Gate agent.
2. Registration returns a one-time `agk_live_...` API key — store it as a secret, it is shown once.
3. Install the SDK and point it at your agent's slug, UUID, or bound RSID.

## Install

```bash
npm install dispatchagentguard
```

## 5-minute setup (recommended)

Registration issues your credentials once — export them and you're done:

```bash
export GUARDRAIL_API_KEY=agk_live_...        # from Governed Entities → AI AGENT GATE REGISTRY
export GUARDRAIL_AGENT_ID=finance-bot       # agent slug, UUID, or AIAGENT RSID
export GUARDRAIL_MODE=enforce               # optional: 'shadow' for dry-run
```

```ts
import { DispatchAgentGuard } from 'dispatchagentguard';

const guard = DispatchAgentGuard.fromEnv();  // reads the env vars above
await guard.ping();                      // verifies key + RSID binding live
```

Prefer explicit config? `new DispatchAgentGuard({ apiKey, agentId, endpoint, mode })` works identically — `agentId` accepts your agent **slug, UUID, or bound AIAGENT RSID**.

## Quickstart

```ts
import { DispatchAgentGuard } from 'dispatchagentguard';

const guardrail = new DispatchAgentGuard({
  apiKey: process.env.GUARDRAIL_AGENT_KEY, // agk_live_... (one-time secret)
  agentId: 'finance-refund-bot',           // agent slug, UUID, or AIAGENT RSID
  endpoint: 'https://rmiasin.raltecalv.com/api/guardrail',
  mode: 'enforce',                         // 'shadow' logs violations without blocking
});

const safeIssueRefund = guardrail.wrapTool(
  'stripe.refunds.create',
  async (args: { chargeId: string; amountCents: number; currency: string }) => {
    return await stripe.refunds.create({ charge: args.chargeId, amount: args.amountCents });
  },
  { actionType: 'financial.write' }
);

const result = await safeIssueRefund(
  { chargeId: 'ch_3Qx9L2K', amountCents: 2500, currency: 'usd' },
  { sessionId: 'sess_99', actorId: 'usr_42', environment: 'prod' }
);
```

## API surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `evaluate(tool, args, ctx)` | `POST /evaluate` | Policy decision + signed audit event |
| `execute({...})` | `POST /proxy/execute` | Full 6-stage pipeline: attestation + settlement mandate |
| `mintWorkloadToken()` | `POST /tokens/mint` | Exchange API key for a short-lived `agwrk.` PoP token |
| `wrapTool(name, fn)` | — | Wrap any async handler with Gate enforcement + HITL |
| `wrapModelTools(map)` | — | Batch-wrap model tool handlers → `tool_result` JSON strings |
| `waitForApproval(id)` | `GET /approvals/:id` | Poll a HITL checkpoint until decided/expired |
| `getApproval(id)` | `GET /approvals/:id` | Fetch one approval record |
| `redeemApproval(id)` | `POST /approvals/:id/redeem` | Single-use release of injected credentials + attestation after APPROVED |
| `decideApproval(id, decision, { accessToken })` | `POST /approvals/:id/decide` | Governor-side decision (portal session JWT, not agent key) |
| `simulatePolicy(draft)` | `POST /policies/simulate` | Replay audit traffic against a draft rule before publishing |
| `rollbackPolicy(id, { accessToken })` | `POST /policies/:id/rollback` | Governor-side policy version rollback |
| `getState()` | `GET /state` | Live agents, policies, approvals, audit logs |
| `verifyAuditChain()` | `GET /audit/verify` | Hash-chain integrity check |
| `exportAudit()` | `GET /audit/export` | SOC 2 audit bundle |
| `scanForSensitiveData(value)` | — | Client-side DLP scan → redacted findings |

## Full pipeline execution

`execute()` runs the complete data plane and returns the attestation token, scoped settlement mandate (`agpay`), identity-layer evidence, and audit event hash:

```ts
const res = await guardrail.execute({
  toolName: 'postgres.query',
  arguments: { sql: 'SELECT id FROM orders LIMIT 10' },
  ctx: { sessionId: 'sess_1', environment: 'prod' },
  counterpartyId: 'org_counterparty',
});

if (res.decision === 'ALLOW') {
  console.log(res.attestationToken, res.settlementMandateToken);
}
```

Note: in `enforce` mode a DENY returns HTTP 403 **with the full evaluation payload** — `execute()` resolves it as a normal result; inspect `res.decision`.

## Model tool-call integration

```ts
const tools = guardrail.wrapModelTools({
  'stripe.refunds.create': async ({ chargeId, amountCents }) =>
    stripe.refunds.create({ charge: chargeId, amount: amountCents }),
  'db.query': async ({ sql }) => db.query(sql),
}, { agentId: 'ops-agent', sessionId: 'sess_1', environment: 'prod' });

// Claude tool_use / OpenAI tool_calls dispatch:
const toolResultJson = await tools['stripe.refunds.create'](args);
```

Denied calls return `{ "error": "...", "decision": "DENY" }` JSON instead of throwing — feed it straight back as the model's tool result.

## MCP servers

`createGuardedMcpTools()` exposes your handlers through the standard MCP `tools/list` + `tools/call` surface with full Gate enforcement:

```ts
const mcp = guard.createGuardedMcpTools(
  {
    'db.query': async ({ sql }) => db.query(sql),
    'stripe.refunds.create': async ({ chargeId, amountCents }) =>
      stripe.refunds.create({ charge: chargeId, amount: amountCents }),
  },
  { sessionId: 'sess_1', environment: 'prod' }
);

mcp.listTools();                    // -> [{ name: 'db.query', ... }, ...]
const result = await mcp.callTool('db.query', { sql: 'SELECT 1' });
// -> { content: [{ type: 'text', text: '<json>' }], isError? }
```

Wire `listTools`/`callTool` into your MCP server's JSON-RPC dispatch — every call is policy-checked, DLP-scanned (if enabled), attested, and audited before the handler runs.

## Client-side DLP (secret stripping)

Enable `dlp: true` to scan tool arguments for secrets and PII **before** anything reaches The Gate or an upstream service — Stripe/OpenAI/AWS/GitHub/Slack keys, JWTs, PEM private keys, credit cards (Luhn-verified), SSNs, credential assignments, and `.env`-style lines:

```ts
const guard = new DispatchAgentGuard({ apiKey, agentId, dlp: true });
// or per-tool: guard.wrapTool(name, fn, { dlp: true })
```

Findings produce an immediate synthetic `DENY` (`ruleId: 'dlp_preflight'`) with **redacted** previews — the raw secret never leaves your process and is never logged. Use the standalone `scanForSensitiveData(value)` export to audit payloads yourself.

## Human-in-the-loop approvals

When a policy returns `REQUIRE_APPROVAL`, the SDK either polls the approval endpoint or delegates to your callback:

```ts
const guardrail = new DispatchAgentGuard({
  apiKey, agentId, endpoint,
  onApprovalRequired: async (req) => {
    // POST to your Slack/UI; resolve true/false or 'APPROVED'/'REJECTED'
    return await askHumanInLoop(req);
  },
});
```

Approvals are decided by governors (CITIZEN/INSTITUTION or TIERFOUR adjudicators) in the portal — the agent API key cannot approve its own requests. `decideApproval()` exists for governor-side tooling and requires a portal session `accessToken`.

### Approval webhooks & secretless credentials

Governors configure both per agent on **Governed Entities → AI AGENT GATE REGISTRY → Ops** (or `PATCH /api/guardrail/agents/:id`):

- **`approvalWebhookUrl`** — HTTPS endpoint notified on every `REQUIRE_APPROVAL`. Slack (`hooks.slack.com`), Teams (`office.com`/`logic.azure`), and generic JSON payloads are auto-detected.
- **`credentialBindings`** — maps tool patterns to credential slots backed by `env:VAR_NAME` references on the Gate server, e.g. `{ "stripe.refunds.*": { "stripeSecretKey": "env:GATE_CRED_STRIPE" } }`. Literal secrets are rejected at every layer.

On `ALLOW`, `injectedCredentials` arrives in the result; on approved HITL calls, `wrapTool` redeems the checkpoint automatically. Handlers receive them via the second argument — never persist or log them:

```ts
const safeRefund = guard.wrapTool(
  'stripe.refunds.create',
  async (args, exec) => {
    // exec.credentials.stripeSecretKey — Gate-held secret, injected post-policy
    return stripe.refunds.create(args, {
      stripeAccount: undefined,
      // use exec.credentials.stripeSecretKey as the upstream credential
    });
  },
  { returnJsonString: true }
);
```

`exec` also carries `attestationToken`, `settlementMandateToken`, `auditId`, and `decision`. Manual flow: `await guard.redeemApproval(approvalId)` after `waitForApproval()` returns `'APPROVED'` — single-use, bound to your agent identity.

## Security model

- **Layer 1** — registered AIAGENT RSID binding (spec-format checksum verified server-side; DB trigger enforced).
- **Layer 2** — `agk_live_...` API key exchanged for short-lived `agwrk.` workload tokens with an ephemeral Ed25519 Proof-of-Possession key.
- **Layer 3** — monotonic delegation chains; downstream hops can only shrink permissions.
- **Layer 4** — per-request Ed25519 HTTP Message Signature over `@method @path @agent-rsid @session-id @tool-name @environment @payload-hash @timestamp-ms @nonce`, plus a canonical-JSON SHA-256 payload hash.
- **Secretless execution** — upstream credentials live only in Gate server env vars, are injected into ALLOW responses (or single-use approval redemptions), and only slot *names* reach the audit log.
- **Outbound alerting** — governors attach HTTPS webhooks (Slack/Teams/generic) that fire on every approval checkpoint.

The SDK reproduces the Gate's canonical serialization byte-for-byte; signatures verify in Node (`node:crypto`) and WebCrypto runtimes (edge functions, browsers, Deno).

## Configuration reference

```ts
new DispatchAgentGuard({
  apiKey?: string;                    // agk_live_... — omit only for public reads
  agentId?: string;                   // slug | UUID | AIAGENT RSID (required for calls)
  endpoint?: string;                  // default https://rmiasin.raltecalv.com/api/guardrail
  mode?: 'enforce' | 'shadow';        // default 'enforce'
  topology?: 'in_process_sdk' | 'sidecar_proxy' | 'edge_gateway';
  callerIdentityClass?: 'AIAGENT';    // default 'AIAGENT' — the only executable class
  useShortLivedTokens?: boolean;      // default true — agwrk. PoP tokens
  tokenTtlSeconds?: number;           // default 300
  requireWorkloadProof?: boolean;     // default false — demand X-Signature server-side
  delegationChain?: DelegationHop[];  // governor → agent → sub-agent permissions
  onApprovalRequired?: (req) => Promise<'APPROVED' | 'REJECTED' | boolean>;
  dlp?: boolean;                     // client-side secret/PII pre-flight scan
  headers?: Record<string, string>;   // extra headers on every request
});

// Or zero-config:
const guard = DispatchAgentGuard.fromEnv();
await guard.ping();
```

## Errors

- `GuardrailAuthError` — transport/auth failures (bad key, unsigned request rejected, non-JSON response).
- `GuardrailPolicyDeniedError` — thrown by `wrapTool` (non-JSON mode) when the Gate returns `DENY`.
- A missing `agentId` throws `GuardrailAuthError` immediately — the Gate never executes for unregistered or RSID-less agents.
