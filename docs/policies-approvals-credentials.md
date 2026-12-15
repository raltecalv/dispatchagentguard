# Policies, approvals & credentials

## Policy rules

Rules evaluate deterministically (<15ms) against tool name patterns and argument/context conditions:

```json
{
  "id": "stripe-refund-guard",
  "toolPattern": "stripe.refunds.*",
  "effect": "REQUIRE_APPROVAL",
  "conditions": [
    { "field": "args.amountCents", "op": "gt", "value": 5000 }
  ],
  "reason": "Refunds over $50 require finance approval"
}
```

- Wildcards: `stripe.*`, `db.*`, exact names.
- Condition fields: `args.*` and `ctx.*` with `gt`, `lt`, `gte`, `lte`, `equals`, `icontains`, `matches`, `in`.
- Built-in deny patterns block destructive SQL (`DROP TABLE`, `TRUNCATE`) before rules run.
- Unmapped tools in `prod` fail closed with DENY.

## Shadow mode & simulation

```ts
await guard.evaluate({ toolName: '…', arguments: {}, environment: 'prod', mode: 'shadow' });
await guard.simulatePolicy({ rules: draftRules });   // replay drafts on audit history
await guard.rollbackPolicy(versionId);               // governor session required
```

## Approvals

`REQUIRE_APPROVAL` creates an approval request, fires the agent's configured webhook (Slack/Teams/generic JSON, HTTPS only), and pauses execution.

```ts
await guard.waitForApproval(approvalId, 10 * 60 * 1000);
const redeem = await guard.redeemApproval(approvalId); // credentials + attestation, single-use
await guard.decideApproval(approvalId, 'APPROVED', 'reason'); // governor session JWT
```

Agents cannot self-approve — `decideApproval` requires a governor session.

## Secretless credentials

Bind tool patterns to `env:`-referenced secret slots in `agents.metadata.credential_bindings`:

```json
{ "credential_bindings": { "stripe.refunds.*": { "stripeSecretKey": "env:GATE_CRED_STRIPE" } } }
```

Literal secrets are rejected — values resolve from the Gate server's environment at execution time. ALLOW returns `injectedCredentials` inline; approved executions release them once via `redeemApproval()`. Audit logs record slot names only.

## DLP

`scanForSensitiveData(value)` or `dlp: true` scans payloads for provider keys, tokens, JWTs, PEM keys, Luhn-verified cards, SSNs, and `.env` lines — findings produce a synthetic DENY before anything leaves your process.
