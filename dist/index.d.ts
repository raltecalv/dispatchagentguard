/**
 * dispatchagentguard — Agent Guardrail & Audit Proxy SDK
 *
 * Drop-in client for The Gate: deterministic policy enforcement, 4-layer
 * AIAGENT identity (registered RMIASIN RSID + agk_live_ API key + agwrk.
 * workload tokens + Ed25519 HTTP message signatures), monotonic delegation
 * chains, human-in-the-loop approvals, and hash-chained audit logs.
 *
 * Wire contract (matches the PORTAL `/api/guardrail` surface):
 *   POST /tokens/mint            — exchange agent credential for agwrk. + PoP key
 *   POST /evaluate               — policy decision + audit event
 *   POST /proxy/execute          — full 6-stage pipeline (attestation + mandate)
 *   POST /handshake/execute      — B2B agent-to-agent clearing handshake
 *   GET  /approvals/:id          — poll HITL approval status
 *   POST /approvals/:id/decide   — governor-side approval decision (session JWT)
 *   GET  /state | /audit/verify | /audit/export — control-plane reads
 */
export type Decision = 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
export type Environment = 'dev' | 'staging' | 'prod';
export type DeploymentTopology = 'in_process_sdk' | 'sidecar_proxy' | 'edge_gateway';
export type GuardrailMode = 'enforce' | 'shadow';
/**
 * Agent identifier accepted by The Gate: agent slug, agent UUID, or the
 * canonical/display RMIASIN AIAGENT RSID the agent is bound to.
 */
export type AgentIdentifier = string;
export interface DelegationHop {
    hopIndex: number;
    principalId: string;
    principalClass: 'CITIZEN' | 'INSTITUTION' | 'SYSTEM' | 'AIAGENT';
    rsid: string;
    label: string;
    allowedTools: string[];
    maxAmountCents: number;
    allowedEnvironments: Environment[];
    maxTtlSeconds: number;
}
export interface MintedWorkloadToken {
    workloadToken: string;
    jti: string;
    agentId: string;
    agentSlug: string;
    agentRsid: string;
    did: string;
    spiffeId: string;
    expiresAt: string;
    ttlSeconds: number;
    signatureAlgorithm: 'Ed25519';
    popPrivateKeyPem: string;
    popPublicKeyFingerprint: string;
    delegationChain: DelegationHop[];
}
export interface ApprovalRequest {
    id: string;
    agentId: string;
    toolName: string;
    arguments: Record<string, unknown>;
    reason: string;
    expiresAt: string;
}
export interface GuardrailConfig {
    /**
     * The agent's `agk_live_...` API key issued once at Gate registration.
     * Presented as `x-guardrail-key` when workload tokens are disabled, and to
     * `/tokens/mint` when exchanging for short-lived `agwrk.` tokens.
     */
    apiKey?: string;
    /**
     * Agent slug, UUID, or bound AIAGENT RSID. Required for every call —
     * The Gate never executes for an unregistered or RSID-less agent.
     */
    agentId?: AgentIdentifier;
    /** Defaults to `https://rmiasin.raltecalv.com/api/guardrail`. */
    endpoint?: string;
    mode?: GuardrailMode;
    topology?: DeploymentTopology;
    /**
     * Caller class claim. The Gate only executes for `AIAGENT`; keep the
     * default unless you are testing denial paths.
     */
    callerIdentityClass?: 'AIAGENT';
    useShortLivedTokens?: boolean;
    tokenTtlSeconds?: number;
    requireWorkloadProof?: boolean;
    delegationChain?: DelegationHop[];
    onApprovalRequired?: (req: ApprovalRequest) => Promise<'APPROVED' | 'REJECTED' | boolean>;
    /**
     * Client-side DLP pre-flight (default false). When enabled, tool arguments
     * are scanned for secrets/PII before any Gate call; findings produce an
     * immediate synthetic DENY — the payload never leaves the process.
     */
    dlp?: boolean;
    /** Extra headers merged into every request (e.g. tracing ids). */
    headers?: Record<string, string>;
}
export interface ToolCallContext {
    agentId: AgentIdentifier;
    sessionId: string;
    actorId?: string;
    environment?: Environment;
    counterpartyId?: string;
    delegationChain?: DelegationHop[];
    metadata?: Record<string, unknown>;
}
export interface IdentityLayers {
    layer1_unique_agent_id?: Record<string, unknown>;
    layer2_crypto_proof?: Record<string, unknown>;
    layer3_delegation_chain?: Record<string, unknown>;
    layer4_runtime_context?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface PolicyEvaluationResult {
    decision: Decision;
    ruleId?: string;
    reason?: string;
    approvalId?: string;
    attestationToken?: string | null;
    settlementMandateToken?: string | null;
    identityLayers?: IdentityLayers | Record<string, unknown>;
    payloadHash?: string;
    nonce?: string;
    signature: string;
    latencyMs?: number;
    auditId?: string;
    eventHash?: string;
    sequence?: number;
    /**
     * Gate-injected credentials resolved from the agent's server-side
     * `credential_bindings` (env:VAR references). Present only on ALLOW —
     * the agent never stores these; pass them straight to the upstream call.
     */
    injectedCredentials?: Record<string, string>;
}
/**
 * Second argument passed to wrapped handlers after an ALLOW decision.
 * `credentials` contains Gate-injected secrets (secretless execution) —
 * never log or persist them.
 */
export interface ToolExecutionContext {
    decision: Decision;
    credentials?: Record<string, string>;
    attestationToken?: string | null;
    settlementMandateToken?: string | null;
    auditId?: string;
}
export interface ProxyExecutionResult extends PolicyEvaluationResult {
    mode?: GuardrailMode;
    evaluationMs?: number;
    settlement?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface GateAgentRecord {
    id: string;
    slug: string;
    name: string;
    rmiasin_rsid?: string | null;
    did?: string | null;
    environment?: Environment;
    status?: 'active' | 'suspended' | 'revoked';
    key_prefix?: string;
    escrow_balance_cents?: number;
    daily_spend_cap_cents?: number;
    monthly_spend_cap_cents?: number;
    daily_spent_cents?: number;
    [key: string]: unknown;
}
export interface GateStateSnapshot {
    agents?: GateAgentRecord[];
    policies?: Array<Record<string, unknown>>;
    approvals?: Array<Record<string, unknown>>;
    auditLogs?: Array<Record<string, unknown>>;
    mandates?: Array<Record<string, unknown>>;
    b2bHandshakes?: Array<Record<string, unknown>>;
    metrics?: Record<string, unknown>;
    verification?: {
        valid: boolean;
        checkedCount: number;
        firstBrokenSequence: number | null;
        reason?: string;
    };
    connection?: {
        mode?: 'supabase_synced' | 'local_gate';
        authenticated?: boolean;
        userRsid?: string | null;
    };
    [key: string]: unknown;
}
export interface AuditVerificationResult {
    valid: boolean;
    checkedCount: number;
    firstBrokenSequence: number | null;
    reason?: string;
    keyFingerprint?: string;
}
export interface ConditionNode {
    field: string;
    op: 'eq' | 'neq' | 'gt' | 'gte' | 'lt' | 'lte' | 'contains' | 'icontains' | 'matches' | 'in' | 'exists';
    value?: unknown;
}
export type PolicyConditionNode = ConditionNode | {
    all: PolicyConditionNode[];
} | {
    any: PolicyConditionNode[];
} | {
    not: PolicyConditionNode;
};
export interface PolicyDraft {
    name?: string;
    priority?: number;
    tool_pattern?: string;
    action_type?: string;
    environments?: Environment[];
    conditions?: PolicyConditionNode;
    effect: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
}
export interface PolicySimulationReport {
    draftRule: {
        name: string;
        tool_pattern: string;
        effect: string;
        priority: number;
    };
    totalLogsEvaluated: number;
    currentlyAllowedOrApproved: number;
    newlyBlockedCount: number;
    newlyApprovalCount: number;
    dollarsProtectedCents: number;
    changedSamples: Array<{
        auditId: string;
        sequence: number;
        tool_name: string;
        agent_slug: string;
        amountCents: number;
        beforeDecision: string;
        afterDecision: string;
        reason: string;
    }>;
}
export type DlpCategory = 'stripe_secret_key' | 'aws_access_key' | 'github_token' | 'slack_token' | 'jwt' | 'private_key' | 'credit_card' | 'ssn' | 'credential_assignment' | 'env_secret';
export interface DlpFinding {
    category: DlpCategory;
    /** JSON-path-ish location of the offending value, e.g. `args.note`. */
    path: string;
    /** Redacted preview — never the raw secret. */
    preview: string;
}
/**
 * Recursively scan any JSON-ish value for high-confidence secrets and PII.
 * Returns findings with redacted previews — safe to log or return to models.
 */
export declare function scanForSensitiveData(value: unknown, basePath?: string): DlpFinding[];
export declare class GuardrailPolicyDeniedError extends Error {
    readonly toolName: string;
    readonly evaluation: PolicyEvaluationResult;
    constructor(toolName: string, evaluation: PolicyEvaluationResult);
}
export declare class GuardrailAuthError extends Error {
    constructor(message: string);
}
export declare class DispatchAgentGuard {
    private readonly endpoint;
    private readonly basePath;
    private readonly apiKey?;
    private readonly defaultAgentId?;
    private readonly callerIdentityClass;
    private readonly mode;
    private readonly topology;
    private readonly useShortLivedTokens;
    private readonly tokenTtlSeconds;
    private readonly requireWorkloadProof;
    private readonly defaultDelegationChain?;
    private readonly onApprovalRequired?;
    private readonly dlpEnabled;
    private readonly extraHeaders;
    private cachedWorkloadToken;
    constructor(config?: GuardrailConfig);
    /**
     * Zero-config setup from environment variables — the fastest path to a
     * working integration:
     *
     *   GUARDRAIL_API_KEY   — agk_live_... key from agent registration
     *   GUARDRAIL_AGENT_ID  — agent slug, UUID, or bound AIAGENT RSID
     *   GUARDRAIL_ENDPOINT  — optional, defaults to production
     *   GUARDRAIL_MODE      — optional 'enforce' (default) | 'shadow'
     */
    static fromEnv(env?: Record<string, string | undefined>): DispatchAgentGuard;
    /**
     * Connectivity + auth check. Returns Gate state summary; throws
     * GuardrailAuthError if the endpoint or credentials are bad.
     */
    ping(): Promise<{
        ok: true;
        connection?: GateStateSnapshot['connection'];
        agentCount?: number;
    }>;
    private baseHeaders;
    private apiKeyHeaders;
    private resolveAgentId;
    private createNonce;
    private request;
    /**
     * Layer 2: exchange the agent credential for a short-lived `agwrk.` workload
     * token plus an ephemeral Ed25519 Proof-of-Possession key used to sign every
     * subsequent request.
     */
    mintWorkloadToken(options?: {
        agentId?: AgentIdentifier;
        ttlSeconds?: number;
        delegationChain?: DelegationHop[];
        scopeTools?: string[];
        maxAmountCents?: number;
        environments?: Environment[];
    }): Promise<MintedWorkloadToken>;
    private ensureWorkloadToken;
    /**
     * Compute the Layer-4 payload hash and Layer-2/4 Ed25519 HTTP Message
     * Signature for a Gate request. Works in Node (node:crypto) and in
     * WebCrypto runtimes (edge functions, browsers, Deno).
     */
    private signRequestHeaders;
    /**
     * Policy evaluation through The Gate — returns the decision plus the signed
     * audit event reference. Throws GuardrailAuthError on transport/auth
     * failures; DENY decisions resolve normally (inspect `.decision`).
     */
    evaluate(toolName: string, args: Record<string, unknown>, ctx: ToolCallContext, actionType?: string): Promise<PolicyEvaluationResult>;
    /**
     * Full 6-stage Gate pipeline (`/proxy/execute`): identity verification,
     * workload-token + HTTP-signature checks, context hydration, policy
     * evaluation, Ed25519 attestation, and scoped settlement mandate minting.
     */
    execute(params: {
        toolName: string;
        arguments?: Record<string, unknown>;
        actionType?: string;
        ctx?: Partial<ToolCallContext>;
        counterpartyId?: string;
        mode?: GuardrailMode;
        deploymentTopology?: DeploymentTopology;
        requireWorkloadProof?: boolean;
        delegationChain?: DelegationHop[];
        overrideSessionSpendCents?: number;
    }): Promise<ProxyExecutionResult>;
    /**
     * Wrap any async tool handler (MCP, OpenAI tool_calls, Anthropic tool_use,
     * Stripe, Postgres) with policy enforcement, HITL approval pausing, and
     * signed audit logging. `returnJsonString: true` returns structured
     * `{ error, decision }` JSON for Claude `tool_result` / OpenAI `role:"tool"`.
     */
    wrapTool<TArgs extends Record<string, unknown>, TResult>(toolName: string, handler: (args: TArgs, exec?: ToolExecutionContext) => Promise<TResult>, options: {
        actionType?: string;
        defaultContext?: Partial<ToolCallContext>;
        returnJsonString: true;
        dlp?: boolean;
    }): (args: TArgs, ctx?: Partial<ToolCallContext>) => Promise<string>;
    wrapTool<TArgs extends Record<string, unknown>, TResult>(toolName: string, handler: (args: TArgs, exec?: ToolExecutionContext) => Promise<TResult>, options?: {
        actionType?: string;
        defaultContext?: Partial<ToolCallContext>;
        returnJsonString?: false;
        dlp?: boolean;
    }): (args: TArgs, ctx?: Partial<ToolCallContext>) => Promise<TResult>;
    /**
     * Wrap a dictionary of model tool handlers into ready-to-dispatch
     * `Promise<string>` executors compatible with Claude `tool_use` /
     * `tool_result` and OpenAI `tool_calls` / `role: "tool"`.
     */
    wrapModelTools<TMap extends Record<string, (args: any) => Promise<unknown>>>(handlers: TMap, defaultContext?: Partial<ToolCallContext>): {
        [K in keyof TMap]: (args: Parameters<TMap[K]>[0], ctx?: Partial<ToolCallContext>) => Promise<string>;
    };
    /**
     * Poll a human-in-the-loop approval until decided or expired.
     */
    waitForApproval(approvalId: string, timeoutMs?: number, pollIntervalMs?: number): Promise<'APPROVED' | 'REJECTED' | 'EXPIRED'>;
    /** Fetch a single approval record (status, decided_by, timestamps). */
    getApproval(approvalId: string): Promise<Record<string, unknown>>;
    /**
     * Governor-side approval decision. Requires a portal session access token
     * (CITIZEN/INSTITUTION governor or TIERFOUR adjudicator) — NOT the agent
     * API key. Agents cannot approve their own requests.
     */
    decideApproval(approvalId: string, decision: 'APPROVED' | 'REJECTED', options?: {
        accessToken?: string;
        decidedBy?: string;
    }): Promise<Record<string, unknown>>;
    /**
     * Redeem an APPROVED human-in-the-loop checkpoint — single-use release of
     * Gate-held injected credentials plus a fresh attestation token, bound to
     * the original gated payload. Call this after `waitForApproval()` returns
     * 'APPROVED' (wrapTool does it automatically) and pass `credentials` to
     * the upstream call. Never persist them.
     */
    redeemApproval(approvalId: string, options?: {
        agentId?: AgentIdentifier;
    }): Promise<{
        approvalId: string;
        toolName: string;
        credentials: Record<string, string>;
        credentialSlots: string[];
        attestationToken: string;
        auditId: string;
    }>;
    /** Live Gate state: agents, policies, approvals, audit logs, metrics. */
    getState(): Promise<GateStateSnapshot>;
    /** Verify the hash-chained audit ledger integrity. */
    verifyAuditChain(): Promise<AuditVerificationResult>;
    /** Download the SOC 2 audit export bundle (agents, policies, approvals, logs, verification). */
    exportAudit(): Promise<Record<string, unknown>>;
    /**
     * Replay recent audit traffic against a draft policy rule without
     * publishing it — returns what would newly be blocked, paused, or how much
     * spend it would have protected. Governor/policy-authoring tool; does not
     * mutate live rules.
     */
    simulatePolicy(draft: PolicyDraft): Promise<{
        report: PolicySimulationReport;
    }>;
    /**
     * Roll a policy back to its previous stored version. Governor-side control
     * plane — requires a portal session accessToken, not the agent API key.
     */
    rollbackPolicy(policyId: string, options?: {
        targetVersion?: number;
        accessToken?: string;
    }): Promise<Record<string, unknown>>;
    /**
     * MCP-shaped guarded tool gateway. Handlers are wrapped with full Gate
     * enforcement (policy, HITL, DLP, audit) and exposed through the standard
     * MCP `tools/list` + `tools/call` surface so any MCP server can mount them
     * with ~3 lines of glue:
     *
     *   const mcp = guard.createGuardedMcpTools({ 'db.query': fn, ... }, ctx);
     *   // tools/list  -> mcp.listTools()
     *   // tools/call  -> mcp.callTool(name, args) -> { content, isError? }
     */
    createGuardedMcpTools<TMap extends Record<string, (args: any) => Promise<unknown>>>(handlers: TMap, defaultContext?: Partial<ToolCallContext>): {
        listTools: () => Array<{
            name: string;
            description?: string;
            inputSchema?: Record<string, unknown>;
        }>;
        callTool: (name: string, args: Record<string, unknown>, ctx?: Partial<ToolCallContext>) => Promise<{
            content: Array<{
                type: 'text';
                text: string;
            }>;
            isError?: boolean;
        }>;
        tools: {
            [K in keyof TMap]: (args: Parameters<TMap[K]>[0], ctx?: Partial<ToolCallContext>) => Promise<string>;
        };
    };
}
export { DispatchAgentGuard as AgentGuardrail, DispatchAgentGuard as Guardrail };
export default DispatchAgentGuard;
