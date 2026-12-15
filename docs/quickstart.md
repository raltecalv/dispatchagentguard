# Quickstart — dispatchagentguard

Guard your first AI-agent tool call in ~5 minutes.

## 1. Register an AI agent

The SDK does not register identities. On the RMIASIN portal, provision an AIAGENT gate agent under your CITIZEN or INSTITUTION account (Governed Entities → AI AGENT GATE REGISTRY). You receive:

- `agk_live_…` API key (shown once)
- agent slug / UUID / bound AIAGENT RSID
- the agent's configured environment (`dev` / `staging` / `prod`)

## 2. Install

```bash
npm install dispatchagentguard
```

## 3. Configure environment

```bash
GUARDRAIL_API_KEY=agk_live_your_key
GUARDRAIL_AGENT_ID=your-agent-slug
GUARDRAIL_ENVIRONMENT=prod
```

## 4. Guard a tool

```ts
import { DispatchAgentGuard } from 'dispatchagentguard';

const guard = DispatchAgentGuard.fromEnv();
await guard.ping(); // verify key + binding

const refund = guard.wrapTool(
  {
    name: 'stripe.refunds.create',
    description: 'Issue a Stripe refund',
    parameters: {
      type: 'object',
      properties: { chargeId: { type: 'string' }, amountCents: { type: 'number' } },
      required: ['chargeId'],
    },
  },
  async (args, exec) => {
    // exec.credentials: Gate-injected secrets — never store them.
    return issueRefund(args.chargeId, args.amountCents, exec.credentials?.stripeSecretKey);
  },
);

const result = await refund.handler({ chargeId: 'ch_123', amountCents: 2500 });
// result.decision: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL'
```

## Notes

- `environment` is bound into the signed payload hash — it must match the agent's Gate configuration.
- DENY returns HTTP 403 **with** the decision body; the SDK resolves it as a normal result.
- REQUIRE_APPROVAL returns an `approvalId`; `wrapTool` waits and redeems automatically, or use `waitForApproval()` / `redeemApproval()` manually.
