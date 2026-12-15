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
  op:
    | 'eq'
    | 'neq'
    | 'gt'
    | 'gte'
    | 'lt'
    | 'lte'
    | 'contains'
    | 'icontains'
    | 'matches'
    | 'in'
    | 'exists';
  value?: unknown;
}

export type PolicyConditionNode =
  | ConditionNode
  | { all: PolicyConditionNode[] }
  | { any: PolicyConditionNode[] }
  | { not: PolicyConditionNode };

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

export type DlpCategory =
  | 'stripe_secret_key'
  | 'aws_access_key'
  | 'github_token'
  | 'slack_token'
  | 'jwt'
  | 'private_key'
  | 'credit_card'
  | 'ssn'
  | 'credential_assignment'
  | 'env_secret';

export interface DlpFinding {
  category: DlpCategory;
  /** JSON-path-ish location of the offending value, e.g. `args.note`. */
  path: string;
  /** Redacted preview — never the raw secret. */
  preview: string;
}

// ---------------------------------------------------------------------------
// Client-side DLP / secret scanning (pre-flight, before anything reaches The
// Gate or an upstream tool). Regexes target high-confidence secret shapes;
// this complements — never replaces — server-side policy conditions.
// ---------------------------------------------------------------------------

const DLP_PATTERNS: Array<{ category: DlpCategory; regex: RegExp }> = [
  { category: 'private_key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { category: 'stripe_secret_key', regex: /\b[sr]k_(live|test)_[A-Za-z0-9]{16,}\b/ },
  { category: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { category: 'github_token', regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { category: 'slack_token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  {
    category: 'jwt',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  },
  { category: 'credit_card', regex: /\b(?:\d[ -]?){13,19}\b/ },
  { category: 'ssn', regex: /\b\d{3}-\d{2}-\d{4}\b/ },
  {
    category: 'credential_assignment',
    regex:
      /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*['"][^'"\s]{8,}['"]/i,
  },
  { category: 'env_secret', regex: /^\s*[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=\s*\S+/m },
];

function luhnValid(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function redactPreview(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) return '•••';
  return `${trimmed.slice(0, 4)}…${trimmed.slice(-4)}`;
}

/**
 * Recursively scan any JSON-ish value for high-confidence secrets and PII.
 * Returns findings with redacted previews — safe to log or return to models.
 */
export function scanForSensitiveData(
  value: unknown,
  basePath = '$'
): DlpFinding[] {
  const findings: DlpFinding[] = [];
  const visit = (node: unknown, path: string) => {
    // Numeric JSON values can carry card-like digit runs — scan them too.
    if (typeof node === 'number' && Number.isFinite(node) && Math.abs(node) >= 1e12) {
      node = String(node);
    }
    if (typeof node === 'string') {
      for (const { category, regex } of DLP_PATTERNS) {
        const match = node.match(regex);
        if (!match) continue;
        if (category === 'credit_card') {
          const digits = match[0].replace(/\D/g, '');
          if (digits.length < 13 || digits.length > 19 || !luhnValid(digits)) continue;
        }
        findings.push({
          category,
          path,
          preview: redactPreview(match[0]),
        });
        break; // one finding per string is enough signal
      }
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, i) => visit(item, `${path}[${i}]`));
      return;
    }
    if (node !== null && typeof node === 'object') {
      for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
        visit(child, `${path}.${key}`);
      }
    }
  };
  visit(value, basePath);
  return findings;
}

function syntheticDenyResult(
  toolName: string,
  findings: DlpFinding[]
): PolicyEvaluationResult {
  return {
    decision: 'DENY',
    ruleId: 'dlp_preflight',
    reason:
      `Client-side DLP blocked "${toolName}": payload contains ` +
      `${[...new Set(findings.map((f) => f.category))].join(', ')} ` +
      `(paths: ${findings.map((f) => f.path).join(', ')})`,
    signature: 'dlp-preflight',
    latencyMs: 0,
  };
}

export class GuardrailPolicyDeniedError extends Error {
  constructor(
    public readonly toolName: string,
    public readonly evaluation: PolicyEvaluationResult
  ) {
    super(
      `Guardrail blocked "${toolName}" (${evaluation.decision}): ${evaluation.reason || 'Policy denied'}`
    );
    this.name = 'GuardrailPolicyDeniedError';
  }
}

export class GuardrailAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GuardrailAuthError';
  }
}

// ---------------------------------------------------------------------------
// Canonical serialization — MUST stay byte-identical to the Gate's
// `canonicalJson`/`buildCanonicalHttpSignatureMessage` or Layer-2 signatures
// and Layer-4 payload hashes will be rejected.
// ---------------------------------------------------------------------------

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => canonicalize(item));
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    sorted[key] = canonicalize(obj[key]);
  }
  return sorted;
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

function toHex(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

function base64UrlEncode(input: string | Uint8Array): string {
  let bytes: Uint8Array;
  if (typeof input === 'string') {
    bytes = new TextEncoder().encode(input);
  } else {
    bytes = input;
  }
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function sha256Hex(value: string): Promise<string> {
  const data = new TextEncoder().encode(value);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return toHex(digest);
}

interface SignatureMaterial {
  signature: string;
  signatureInput: string;
}

async function signCanonicalMessage(params: {
  popPrivateKeyPem: string;
  popPublicKeyFingerprint: string;
  canonicalMessage: string;
  timestampMs: number;
}): Promise<SignatureMaterial> {
  const messageBytes = new TextEncoder().encode(params.canonicalMessage);

  // Preferred: Node.js crypto (fast, battle-tested Ed25519). Imported at
  // runtime so the same bundle works in edge/browser runtimes.
  interface NodeCryptoLike {
    createPrivateKey(key: string): unknown;
    sign(algorithm: null, data: Uint8Array, key: unknown): Uint8Array;
  }
  try {
    const dynamicImport = new Function(
      'specifier',
      'return import(specifier)'
    ) as (specifier: string) => Promise<{ default?: NodeCryptoLike } & NodeCryptoLike>;
    const nodeCrypto = (await dynamicImport('node:crypto')) as NodeCryptoLike;
    const privKey = nodeCrypto.createPrivateKey(params.popPrivateKeyPem);
    const sig = nodeCrypto.sign(null, messageBytes, privKey);
    return {
      signature: base64UrlEncode(sig),
      signatureInput: buildSignatureInput(params),
    };
  } catch {
    // Fall through to WebCrypto (edge / browser / Deno runtimes).
  }

  const key = await globalThis.crypto.subtle.importKey(
    'pkcs8',
    pemToDer(params.popPrivateKeyPem) as BufferSource,
    { name: 'Ed25519' },
    false,
    ['sign']
  );
  const sigBuffer = await globalThis.crypto.subtle.sign('Ed25519', key, messageBytes);
  return {
    signature: base64UrlEncode(new Uint8Array(sigBuffer)),
    signatureInput: buildSignatureInput(params),
  };
}

function buildSignatureInput(params: {
  popPublicKeyFingerprint: string;
  timestampMs: number;
}): string {
  return (
    `sig1=("@method" "@path" "@agent-rsid" "@session-id" "@tool-name" ` +
    `"@environment" "@payload-hash" "@timestamp-ms" "@nonce");` +
    `created=${Math.floor(params.timestampMs / 1000)};` +
    `keyid="${params.popPublicKeyFingerprint}";alg="ed25519"`
  );
}

function buildCanonicalHttpSignatureMessage(params: {
  method: string;
  path: string;
  agentRsid: string;
  sessionId: string;
  toolName: string;
  environment: Environment;
  payloadHash: string;
  timestampMs: number;
  nonce: string;
}): string {
  return [
    `@method: ${params.method.toUpperCase()}`,
    `@path: ${params.path}`,
    `@agent-rsid: ${params.agentRsid}`,
    `@session-id: ${params.sessionId}`,
    `@tool-name: ${params.toolName}`,
    `@environment: ${params.environment}`,
    `@payload-hash: ${params.payloadHash}`,
    `@timestamp-ms: ${params.timestampMs}`,
    `@nonce: ${params.nonce}`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// SDK
// ---------------------------------------------------------------------------

export class DispatchAgentGuard {
  private readonly endpoint: string;
  private readonly basePath: string;
  private readonly apiKey?: string;
  private readonly defaultAgentId?: AgentIdentifier;
  private readonly callerIdentityClass: 'AIAGENT';
  private readonly mode: GuardrailMode;
  private readonly topology: DeploymentTopology;
  private readonly useShortLivedTokens: boolean;
  private readonly tokenTtlSeconds: number;
  private readonly requireWorkloadProof: boolean;
  private readonly defaultDelegationChain?: DelegationHop[];
  private readonly onApprovalRequired?: GuardrailConfig['onApprovalRequired'];
  private readonly dlpEnabled: boolean;
  private readonly extraHeaders: Record<string, string>;
  private cachedWorkloadToken: MintedWorkloadToken | null = null;

  constructor(config: GuardrailConfig = {}) {
    this.endpoint = (
      config.endpoint || 'https://rmiasin.raltecalv.com/api/guardrail'
    ).replace(/\/+$/, '');
    // The Gate binds signatures to the full request path (e.g.
    // "/api/guardrail/evaluate"), which includes any mount prefix in `endpoint`.
    try {
      this.basePath = new URL(this.endpoint).pathname.replace(/\/+$/, '');
    } catch {
      this.basePath = '/api/guardrail';
    }
    this.apiKey = config.apiKey;
    this.defaultAgentId = config.agentId;
    this.callerIdentityClass = config.callerIdentityClass ?? 'AIAGENT';
    this.mode = config.mode ?? 'enforce';
    this.topology = config.topology ?? 'in_process_sdk';
    this.useShortLivedTokens = config.useShortLivedTokens ?? true;
    this.tokenTtlSeconds = config.tokenTtlSeconds ?? 300;
    this.requireWorkloadProof = config.requireWorkloadProof ?? false;
    this.defaultDelegationChain = config.delegationChain;
    this.onApprovalRequired = config.onApprovalRequired;
    this.dlpEnabled = config.dlp ?? false;
    this.extraHeaders = config.headers ?? {};
  }

  /**
   * Zero-config setup from environment variables — the fastest path to a
   * working integration:
   *
   *   GUARDRAIL_API_KEY   — agk_live_... key from agent registration
   *   GUARDRAIL_AGENT_ID  — agent slug, UUID, or bound AIAGENT RSID
   *   GUARDRAIL_ENDPOINT  — optional, defaults to production
   *   GUARDRAIL_MODE      — optional 'enforce' (default) | 'shadow'
   */
  public static fromEnv(
    env: Record<string, string | undefined> =
      (globalThis as { process?: { env?: Record<string, string | undefined> } })
        .process?.env ?? {}
  ): DispatchAgentGuard {
    const apiKey = env.GUARDRAIL_API_KEY?.trim();
    const agentId = env.GUARDRAIL_AGENT_ID?.trim();
    if (!apiKey || !agentId) {
      throw new GuardrailAuthError(
        'Guardrail env setup requires GUARDRAIL_API_KEY (agk_live_...) and ' +
          'GUARDRAIL_AGENT_ID (agent slug, UUID, or AIAGENT RSID). ' +
          'Register an AIAGENT identity under Governed Entities to obtain them.'
      );
    }
    const mode = env.GUARDRAIL_MODE?.trim().toLowerCase();
    return new DispatchAgentGuard({
      apiKey,
      agentId,
      endpoint: env.GUARDRAIL_ENDPOINT?.trim() || undefined,
      mode: mode === 'shadow' ? 'shadow' : mode === 'enforce' ? 'enforce' : undefined,
    });
  }

  /**
   * Connectivity + auth check. Returns Gate state summary; throws
   * GuardrailAuthError if the endpoint or credentials are bad.
   */
  public async ping(): Promise<{
    ok: true;
    connection?: GateStateSnapshot['connection'];
    agentCount?: number;
  }> {
    const state = await this.getState();
    return {
      ok: true,
      connection: state.connection,
      agentCount: Array.isArray(state.agents) ? state.agents.length : undefined,
    };
  }

  private baseHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      'x-caller-class': this.callerIdentityClass,
      ...this.extraHeaders,
      ...(extra || {}),
    };
  }

  private apiKeyHeaders(): Record<string, string> {
    return this.apiKey ? { 'x-guardrail-key': this.apiKey } : {};
  }

  private resolveAgentId(agentId?: AgentIdentifier): string {
    const resolved = String(agentId || this.defaultAgentId || '').trim();
    if (!resolved) {
      throw new GuardrailAuthError(
        'An agent identifier is required — pass `agentId` (agent slug, UUID, or bound AIAGENT RSID) to the DispatchAgentGuard config or per-call context. The Gate only executes for registered AIAGENT accounts.'
      );
    }
    return resolved;
  }

  private createNonce(): string {
    if (typeof globalThis.crypto?.randomUUID === 'function') {
      return `nce_${globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    }
    return `nce_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
  }

  private async request<T>(
    path: string,
    init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}
  ): Promise<T> {
    const res = await fetch(`${this.endpoint}${path}`, {
      method: init.method ?? 'POST',
      headers: this.baseHeaders({ ...this.apiKeyHeaders(), ...(init.headers || {}) }),
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
    const data = (await res.json().catch(() => null)) as (T & { error?: string }) | null;
    // The Gate returns HTTP 403 with the full evaluation payload when a call
    // is DENIED in enforce mode — that is a decision, not a transport error.
    const deniedWithDecision =
      !res.ok && res.status === 403 && data !== null && 'decision' in data;
    if (!res.ok && !deniedWithDecision) {
      throw new GuardrailAuthError(
        (data as { error?: string } | null)?.error ||
          `Guardrail request failed (${res.status}) for ${path}`
      );
    }
    if (data === null) {
      throw new GuardrailAuthError(`Guardrail returned a non-JSON response for ${path}.`);
    }
    return data;
  }

  /**
   * Layer 2: exchange the agent credential for a short-lived `agwrk.` workload
   * token plus an ephemeral Ed25519 Proof-of-Possession key used to sign every
   * subsequent request.
   */
  public async mintWorkloadToken(options?: {
    agentId?: AgentIdentifier;
    ttlSeconds?: number;
    delegationChain?: DelegationHop[];
    scopeTools?: string[];
    maxAmountCents?: number;
    environments?: Environment[];
  }): Promise<MintedWorkloadToken> {
    const agentId = this.resolveAgentId(options?.agentId);
    const data = await this.request<MintedWorkloadToken & { error?: string }>(
      '/tokens/mint',
      {
        body: {
          agentId,
          callerIdentityClass: this.callerIdentityClass,
          ttlSeconds: options?.ttlSeconds ?? this.tokenTtlSeconds,
          delegationChain: options?.delegationChain ?? this.defaultDelegationChain,
          scopeTools: options?.scopeTools,
          maxAmountCents: options?.maxAmountCents,
          environments: options?.environments,
        },
        headers: this.apiKey ? { 'x-guardrail-key': this.apiKey } : {},
      }
    );
    this.cachedWorkloadToken = data;
    return data;
  }

  private async ensureWorkloadToken(
    agentId: string,
    delegationChain?: DelegationHop[]
  ): Promise<MintedWorkloadToken | null> {
    if (!this.useShortLivedTokens) return null;
    const nowMs = Date.now();
    if (
      this.cachedWorkloadToken &&
      !delegationChain &&
      Date.parse(this.cachedWorkloadToken.expiresAt) - nowMs > 15_000
    ) {
      return this.cachedWorkloadToken;
    }
    try {
      return await this.mintWorkloadToken({ agentId, delegationChain });
    } catch {
      return null;
    }
  }

  /**
   * Compute the Layer-4 payload hash and Layer-2/4 Ed25519 HTTP Message
   * Signature for a Gate request. Works in Node (node:crypto) and in
   * WebCrypto runtimes (edge functions, browsers, Deno).
   */
  private async signRequestHeaders(params: {
    workload: MintedWorkloadToken;
    reqPath: string;
    sessionId: string;
    toolName: string;
    environment: Environment;
    args: Record<string, unknown>;
    actorId: string;
    timestampMs: number;
    nonce: string;
  }): Promise<Record<string, string>> {
    const payloadHash = await sha256Hex(
      canonicalJson({
        toolName: params.toolName,
        arguments: params.args,
        actorId: params.actorId,
        environment: params.environment,
      })
    );
    const canonicalMessage = buildCanonicalHttpSignatureMessage({
      method: 'POST',
      path: params.reqPath,
      agentRsid: params.workload.agentRsid,
      sessionId: params.sessionId,
      toolName: params.toolName,
      environment: params.environment,
      payloadHash,
      timestampMs: params.timestampMs,
      nonce: params.nonce,
    });
    const signed = await signCanonicalMessage({
      popPrivateKeyPem: params.workload.popPrivateKeyPem,
      popPublicKeyFingerprint: params.workload.popPublicKeyFingerprint,
      canonicalMessage,
      timestampMs: params.timestampMs,
    });
    return {
      'x-workload-token': params.workload.workloadToken,
      'x-signature': signed.signature,
      'x-signature-input': signed.signatureInput,
    };
  }

  /**
   * Policy evaluation through The Gate — returns the decision plus the signed
   * audit event reference. Throws GuardrailAuthError on transport/auth
   * failures; DENY decisions resolve normally (inspect `.decision`).
   */
  public async evaluate(
    toolName: string,
    args: Record<string, unknown>,
    ctx: ToolCallContext,
    actionType?: string
  ): Promise<PolicyEvaluationResult> {
    const agentId = this.resolveAgentId(ctx.agentId);
    const nonce = this.createNonce();
    const timestampMs = Date.now();
    const env = ctx.environment ?? 'prod';
    const actorId = ctx.actorId ?? 'usr_operator_demo';
    const delegationChain = ctx.delegationChain ?? this.defaultDelegationChain;
    const workload = await this.ensureWorkloadToken(agentId, delegationChain);

    const proofHeaders = workload
      ? await this.signRequestHeaders({
          workload,
          reqPath: `${this.basePath}/evaluate`,
          sessionId: ctx.sessionId,
          toolName,
          environment: env,
          args,
          actorId,
          timestampMs,
          nonce,
        })
      : this.apiKeyHeaders();

    return this.request<PolicyEvaluationResult>('/evaluate', {
      headers: proofHeaders,
      body: {
        toolName,
        actionType,
        args,
        mode: this.mode,
        topology: this.topology,
        callerIdentityClass: this.callerIdentityClass,
        nonce,
        timestampMs,
        delegationChain,
        requireWorkloadProof: this.requireWorkloadProof,
        ctx: { ...ctx, agentId, callerIdentityClass: this.callerIdentityClass },
      },
    });
  }

  /**
   * Full 6-stage Gate pipeline (`/proxy/execute`): identity verification,
   * workload-token + HTTP-signature checks, context hydration, policy
   * evaluation, Ed25519 attestation, and scoped settlement mandate minting.
   */
  public async execute(params: {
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
  }): Promise<ProxyExecutionResult> {
    const agentId = this.resolveAgentId(params.ctx?.agentId);
    const sessionId =
      params.ctx?.sessionId || `sess_${Date.now().toString(36)}`;
    const actorId = params.ctx?.actorId ?? 'usr_operator_demo';
    const env = params.ctx?.environment ?? 'prod';
    const args = params.arguments ?? {};
    const delegationChain =
      params.delegationChain ?? params.ctx?.delegationChain ?? this.defaultDelegationChain;

    const nonce = this.createNonce();
    const timestampMs = Date.now();

    if (this.dlpEnabled) {
      const findings = scanForSensitiveData(args, 'arguments');
      if (findings.length > 0) {
        return syntheticDenyResult(params.toolName, findings) as ProxyExecutionResult;
      }
    }

    const workload = await this.ensureWorkloadToken(agentId, delegationChain);
    const proofHeaders = workload
      ? await this.signRequestHeaders({
          workload,
          reqPath: `${this.basePath}/proxy/execute`,
          sessionId,
          toolName: params.toolName,
          environment: env,
          args,
          actorId,
          timestampMs,
          nonce,
        })
      : this.apiKeyHeaders();

    return this.request<ProxyExecutionResult>('/proxy/execute', {
      headers: proofHeaders,
      body: {
        agentId,
        callerIdentityClass: this.callerIdentityClass,
        sessionId,
        actorId,
        counterpartyId: params.counterpartyId ?? params.ctx?.counterpartyId,
        environment: env,
        mode: params.mode ?? this.mode,
        deploymentTopology: params.deploymentTopology ?? this.topology,
        nonce,
        timestampMs,
        overrideSessionSpendCents: params.overrideSessionSpendCents,
        toolName: params.toolName,
        actionType: params.actionType,
        arguments: args,
        delegationChain,
        requireWorkloadProof:
          params.requireWorkloadProof ?? this.requireWorkloadProof,
      },
    });
  }

  /**
   * Wrap any async tool handler (MCP, OpenAI tool_calls, Anthropic tool_use,
   * Stripe, Postgres) with policy enforcement, HITL approval pausing, and
   * signed audit logging. `returnJsonString: true` returns structured
   * `{ error, decision }` JSON for Claude `tool_result` / OpenAI `role:"tool"`.
   */
  public wrapTool<TArgs extends Record<string, unknown>, TResult>(
    toolName: string,
    handler: (args: TArgs, exec?: ToolExecutionContext) => Promise<TResult>,
    options: {
      actionType?: string;
      defaultContext?: Partial<ToolCallContext>;
      returnJsonString: true;
      dlp?: boolean;
    }
  ): (args: TArgs, ctx?: Partial<ToolCallContext>) => Promise<string>;
  public wrapTool<TArgs extends Record<string, unknown>, TResult>(
    toolName: string,
    handler: (args: TArgs, exec?: ToolExecutionContext) => Promise<TResult>,
    options?: {
      actionType?: string;
      defaultContext?: Partial<ToolCallContext>;
      returnJsonString?: false;
      dlp?: boolean;
    }
  ): (args: TArgs, ctx?: Partial<ToolCallContext>) => Promise<TResult>;
  public wrapTool<TArgs extends Record<string, unknown>, TResult>(
    toolName: string,
    handler: (args: TArgs, exec?: ToolExecutionContext) => Promise<TResult>,
    options?: {
      actionType?: string;
      defaultContext?: Partial<ToolCallContext>;
      returnJsonString?: boolean;
      /** Override the instance-level `dlp` setting for this tool. */
      dlp?: boolean;
    }
  ): (args: TArgs, ctx?: Partial<ToolCallContext>) => Promise<TResult | string> {
    return async (args: TArgs, ctx?: Partial<ToolCallContext>): Promise<TResult | string> => {
      const mergedCtx: ToolCallContext = {
        agentId:
          ctx?.agentId ||
          options?.defaultContext?.agentId ||
          this.defaultAgentId ||
          '',
        sessionId:
          ctx?.sessionId ||
          options?.defaultContext?.sessionId ||
          `sess_${Date.now()}`,
        actorId: ctx?.actorId || options?.defaultContext?.actorId,
        environment:
          ctx?.environment || options?.defaultContext?.environment || 'prod',
        counterpartyId:
          ctx?.counterpartyId || options?.defaultContext?.counterpartyId,
        delegationChain:
          ctx?.delegationChain ?? options?.defaultContext?.delegationChain,
        metadata: { ...options?.defaultContext?.metadata, ...ctx?.metadata },
      };
      if (!String(mergedCtx.agentId).trim()) {
        const msg =
          'No agent identifier — configure `agentId` (slug/UUID/RSID) on DispatchAgentGuard or pass it in the call context.';
        if (options?.returnJsonString) {
          return JSON.stringify({ error: msg, decision: 'DENY' });
        }
        throw new GuardrailAuthError(msg);
      }

      const returnDenied = (evalResult: PolicyEvaluationResult, msg: string): never | string => {
        if (options?.returnJsonString) {
          return JSON.stringify({
            error: msg,
            decision: evalResult.decision,
            ruleId: evalResult.ruleId ?? null,
            approvalId: evalResult.approvalId ?? null,
          });
        }
        throw new GuardrailPolicyDeniedError(toolName, evalResult);
      };

      const dlpOn = options?.dlp ?? this.dlpEnabled;
      if (dlpOn) {
        const findings = scanForSensitiveData(args, 'args');
        if (findings.length > 0) {
          const denied = syntheticDenyResult(toolName, findings);
          return returnDenied(
            denied,
            denied.reason || `DLP pre-flight blocked "${toolName}".`
          );
        }
      }

      let evaluation: PolicyEvaluationResult;
      try {
        evaluation = await this.evaluate(toolName, args, mergedCtx, options?.actionType);
      } catch (err) {
        if (options?.returnJsonString) {
          return JSON.stringify({
            error: err instanceof Error ? err.message : `Guardrail rejected "${toolName}"`,
            decision: 'DENY',
          });
        }
        throw err;
      }

      const execCtx: ToolExecutionContext = {
        decision: evaluation.decision,
        credentials: evaluation.injectedCredentials,
        attestationToken: evaluation.attestationToken ?? null,
        settlementMandateToken: evaluation.settlementMandateToken ?? null,
        auditId: evaluation.auditId,
      };

      if (this.mode === 'shadow') {
        const res = await handler(args, execCtx);
        return options?.returnJsonString ? JSON.stringify(res) : res;
      }

      if (evaluation.decision === 'DENY') {
        return returnDenied(
          evaluation,
          `Action "${toolName}" blocked by policy: ${evaluation.reason || 'Policy denied'}`
        );
      }

      if (evaluation.decision === 'REQUIRE_APPROVAL') {
        if (!evaluation.approvalId) {
          return returnDenied(
            evaluation,
            `Action "${toolName}" requires approval but no checkpoint was created.`
          );
        }

        if (this.onApprovalRequired) {
          const outcome = await this.onApprovalRequired({
            id: evaluation.approvalId,
            agentId: String(mergedCtx.agentId),
            toolName,
            arguments: args,
            reason: evaluation.reason || 'Human approval required',
            expiresAt: new Date(Date.now() + 900_000).toISOString(),
          });
          const approved = outcome === 'APPROVED' || outcome === true;
          if (!approved) {
            return returnDenied(
              {
                ...evaluation,
                decision: 'DENY',
                reason: `Approval request ${evaluation.approvalId} was REJECTED`,
              },
              `Action "${toolName}" rejected by human approver (${evaluation.approvalId}).`
            );
          }
        } else {
          const status = await this.waitForApproval(evaluation.approvalId);
          if (status !== 'APPROVED') {
            return returnDenied(
              {
                ...evaluation,
                decision: 'DENY',
                reason: `Approval request ${evaluation.approvalId} ended with status ${status}`,
              },
              `Action "${toolName}" ended with approval status ${status}.`
            );
          }
        }
      }

      // Approved HITL checkpoint: redeem it once to collect any Gate-held
      // injected credentials + fresh attestation for the upstream call.
      if (evaluation.decision === 'REQUIRE_APPROVAL' && evaluation.approvalId) {
        try {
          const redeemed = await this.redeemApproval(evaluation.approvalId, {
            agentId: mergedCtx.agentId,
          });
          execCtx.credentials = {
            ...(execCtx.credentials ?? {}),
            ...redeemed.credentials,
          };
          execCtx.attestationToken = redeemed.attestationToken;
          execCtx.auditId = redeemed.auditId;
        } catch {
          // Redemption is best-effort — the approval itself already gated
          // the call; handlers without credential bindings are unaffected.
        }
      }

      const result = await handler(args, execCtx);
      return options?.returnJsonString ? JSON.stringify(result) : result;
    };
  }

  /**
   * Wrap a dictionary of model tool handlers into ready-to-dispatch
   * `Promise<string>` executors compatible with Claude `tool_use` /
   * `tool_result` and OpenAI `tool_calls` / `role: "tool"`.
   */
  public wrapModelTools<
    TMap extends Record<string, (args: any) => Promise<unknown>>,
  >(
    handlers: TMap,
    defaultContext?: Partial<ToolCallContext>
  ): {
    [K in keyof TMap]: (
      args: Parameters<TMap[K]>[0],
      ctx?: Partial<ToolCallContext>
    ) => Promise<string>;
  } {
    const wrapped: Record<
      string,
      (args: Record<string, unknown>, ctx?: Partial<ToolCallContext>) => Promise<string>
    > = {};
    for (const [toolName, handler] of Object.entries(handlers)) {
      wrapped[toolName] = this.wrapTool(toolName, handler as (a: Record<string, unknown>) => Promise<unknown>, {
        defaultContext,
        returnJsonString: true,
      });
    }
    return wrapped as {
      [K in keyof TMap]: (
        args: Parameters<TMap[K]>[0],
        ctx?: Partial<ToolCallContext>
      ) => Promise<string>;
    };
  }

  /**
   * Poll a human-in-the-loop approval until decided or expired.
   */
  public async waitForApproval(
    approvalId: string,
    timeoutMs = 300_000,
    pollIntervalMs = 1500
  ): Promise<'APPROVED' | 'REJECTED' | 'EXPIRED'> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const approval = await this.request<{ status?: string }>(
          `/approvals/${encodeURIComponent(approvalId)}`,
          { method: 'GET' }
        );
        if (approval.status === 'APPROVED') return 'APPROVED';
        if (approval.status === 'REJECTED') return 'REJECTED';
        if (approval.status === 'EXPIRED') return 'EXPIRED';
      } catch {
        // transient — keep polling until deadline
      }
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
    return 'EXPIRED';
  }

  /** Fetch a single approval record (status, decided_by, timestamps). */
  public async getApproval(approvalId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/approvals/${encodeURIComponent(approvalId)}`,
      { method: 'GET' }
    );
  }

  /**
   * Governor-side approval decision. Requires a portal session access token
   * (CITIZEN/INSTITUTION governor or TIERFOUR adjudicator) — NOT the agent
   * API key. Agents cannot approve their own requests.
   */
  public async decideApproval(
    approvalId: string,
    decision: 'APPROVED' | 'REJECTED',
    options?: { accessToken?: string; decidedBy?: string }
  ): Promise<Record<string, unknown>> {
    if (!options?.accessToken) {
      throw new GuardrailAuthError(
        'decideApproval requires a governor portal session accessToken.'
      );
    }
    const res = await fetch(
      `${this.endpoint}/approvals/${encodeURIComponent(approvalId)}/decide`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${options.accessToken}`,
        },
        body: JSON.stringify({
          decision,
          decidedBy: options.decidedBy,
        }),
      }
    );
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      throw new GuardrailAuthError(
        String(data?.error ?? `Approval decision failed (${res.status})`)
      );
    }
    return data ?? {};
  }

  /**
   * Redeem an APPROVED human-in-the-loop checkpoint — single-use release of
   * Gate-held injected credentials plus a fresh attestation token, bound to
   * the original gated payload. Call this after `waitForApproval()` returns
   * 'APPROVED' (wrapTool does it automatically) and pass `credentials` to
   * the upstream call. Never persist them.
   */
  public async redeemApproval(
    approvalId: string,
    options?: { agentId?: AgentIdentifier }
  ): Promise<{
    approvalId: string;
    toolName: string;
    credentials: Record<string, string>;
    credentialSlots: string[];
    attestationToken: string;
    auditId: string;
  }> {
    const agentId = this.resolveAgentId(options?.agentId);
    const headers: Record<string, string> = {
      ...this.apiKeyHeaders(),
      'x-caller-class': this.callerIdentityClass,
    };
    const wt = this.cachedWorkloadToken;
    if (wt && Date.parse(wt.expiresAt) > Date.now()) {
      headers['x-workload-token'] = wt.workloadToken;
    }
    const res = await fetch(
      `${this.endpoint}/approvals/${encodeURIComponent(approvalId)}/redeem`,
      {
        method: 'POST',
        headers: this.baseHeaders(headers),
        body: JSON.stringify({
          agentId,
          callerIdentityClass: this.callerIdentityClass,
        }),
      }
    );
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok || !data) {
      throw new GuardrailAuthError(
        String(data?.error ?? `Approval redemption failed (${res.status})`)
      );
    }
    return data as {
      approvalId: string;
      toolName: string;
      credentials: Record<string, string>;
      credentialSlots: string[];
      attestationToken: string;
      auditId: string;
    };
  }

  /** Live Gate state: agents, policies, approvals, audit logs, metrics. */
  public async getState(): Promise<GateStateSnapshot> {
    const res = await fetch(`${this.endpoint}/state`, {
      headers: this.baseHeaders(this.apiKeyHeaders()),
    });
    const data = (await res.json().catch(() => null)) as GateStateSnapshot | null;
    if (!res.ok || !data) {
      throw new GuardrailAuthError('Unable to load Gate state.');
    }
    return data;
  }

  /** Verify the hash-chained audit ledger integrity. */
  public async verifyAuditChain(): Promise<AuditVerificationResult> {
    return this.request<AuditVerificationResult>('/audit/verify', { method: 'GET' });
  }

  /** Download the SOC 2 audit export bundle (agents, policies, approvals, logs, verification). */
  public async exportAudit(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/audit/export', { method: 'GET' });
  }

  /**
   * Replay recent audit traffic against a draft policy rule without
   * publishing it — returns what would newly be blocked, paused, or how much
   * spend it would have protected. Governor/policy-authoring tool; does not
   * mutate live rules.
   */
  public async simulatePolicy(draft: PolicyDraft): Promise<{
    report: PolicySimulationReport;
  }> {
    return this.request<{ report: PolicySimulationReport }>(
      '/policies/simulate',
      {
        body: {
          name: draft.name,
          priority: draft.priority,
          tool_pattern: draft.tool_pattern,
          action_type: draft.action_type,
          environments: draft.environments,
          conditions: draft.conditions,
          effect: draft.effect,
        },
      }
    );
  }

  /**
   * Roll a policy back to its previous stored version. Governor-side control
   * plane — requires a portal session accessToken, not the agent API key.
   */
  public async rollbackPolicy(
    policyId: string,
    options?: { targetVersion?: number; accessToken?: string }
  ): Promise<Record<string, unknown>> {
    if (!options?.accessToken) {
      throw new GuardrailAuthError(
        'rollbackPolicy requires a governor portal session accessToken.'
      );
    }
    const res = await fetch(
      `${this.endpoint}/policies/${encodeURIComponent(policyId)}/rollback`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${options.accessToken}`,
        },
        body: JSON.stringify({ targetVersion: options.targetVersion }),
      }
    );
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      throw new GuardrailAuthError(
        String(data?.error ?? `Policy rollback failed (${res.status})`)
      );
    }
    return data ?? {};
  }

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
  public createGuardedMcpTools<
    TMap extends Record<string, (args: any) => Promise<unknown>>,
  >(
    handlers: TMap,
    defaultContext?: Partial<ToolCallContext>
  ): {
    listTools: () => Array<{
      name: string;
      description?: string;
      inputSchema?: Record<string, unknown>;
    }>;
    callTool: (
      name: string,
      args: Record<string, unknown>,
      ctx?: Partial<ToolCallContext>
    ) => Promise<{
      content: Array<{ type: 'text'; text: string }>;
      isError?: boolean;
    }>;
    tools: {
      [K in keyof TMap]: (
        args: Parameters<TMap[K]>[0],
        ctx?: Partial<ToolCallContext>
      ) => Promise<string>;
    };
  } {
    const wrapped = this.wrapModelTools(handlers, defaultContext);
    const names = Object.keys(handlers);
    return {
      listTools: () =>
        names.map((name) => ({
          name,
          description: `Guarded by The Gate — policy-enforced, audited, HITL-capable.`,
        })),
      callTool: async (name, args, ctx) => {
        const fn = (wrapped as Record<string, (a: unknown, c?: unknown) => Promise<string>>)[name];
        if (!fn) {
          return {
            content: [
              {
                type: 'text' as const,
                text: JSON.stringify({ error: `Unknown tool "${name}"`, decision: 'DENY' }),
              },
            ],
            isError: true,
          };
        }
        try {
          const text = await fn(args, ctx);
          let parsed: unknown;
          try {
            parsed = JSON.parse(text);
          } catch {
            parsed = text;
          }
          const denied =
            parsed !== null &&
            typeof parsed === 'object' &&
            (parsed as { decision?: string }).decision === 'DENY';
          return {
            content: [{ type: 'text' as const, text }],
            ...(denied ? { isError: true } : {}),
          };
        } catch (err) {
          return {
            content: [
              {
                type: 'text' as const,
                text: JSON.stringify({
                  error: err instanceof Error ? err.message : `Tool "${name}" failed`,
                  decision: 'DENY',
                }),
              },
            ],
            isError: true,
          };
        }
      },
      tools: wrapped,
    };
  }
}

export { DispatchAgentGuard as AgentGuardrail, DispatchAgentGuard as Guardrail };
export default DispatchAgentGuard;
