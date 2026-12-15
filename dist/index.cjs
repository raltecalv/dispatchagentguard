"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  AgentGuardrail: () => DispatchAgentGuard,
  DispatchAgentGuard: () => DispatchAgentGuard,
  Guardrail: () => DispatchAgentGuard,
  GuardrailAuthError: () => GuardrailAuthError,
  GuardrailPolicyDeniedError: () => GuardrailPolicyDeniedError,
  default: () => index_default,
  scanForSensitiveData: () => scanForSensitiveData
});
module.exports = __toCommonJS(index_exports);
var DLP_PATTERNS = [
  { category: "private_key", regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { category: "stripe_secret_key", regex: /\b[sr]k_(live|test)_[A-Za-z0-9]{16,}\b/ },
  { category: "aws_access_key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { category: "github_token", regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { category: "slack_token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  {
    category: "jwt",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/
  },
  { category: "credit_card", regex: /\b(?:\d[ -]?){13,19}\b/ },
  { category: "ssn", regex: /\b\d{3}-\d{2}-\d{4}\b/ },
  {
    category: "credential_assignment",
    regex: /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*['"][^'"\s]{8,}['"]/i
  },
  { category: "env_secret", regex: /^\s*[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=\s*\S+/m }
];
function luhnValid(digits) {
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
function redactPreview(value) {
  const trimmed = value.trim();
  if (trimmed.length <= 8) return "\u2022\u2022\u2022";
  return `${trimmed.slice(0, 4)}\u2026${trimmed.slice(-4)}`;
}
function scanForSensitiveData(value, basePath = "$") {
  const findings = [];
  const visit = (node, path) => {
    if (typeof node === "number" && Number.isFinite(node) && Math.abs(node) >= 1e12) {
      node = String(node);
    }
    if (typeof node === "string") {
      for (const { category, regex } of DLP_PATTERNS) {
        const match = node.match(regex);
        if (!match) continue;
        if (category === "credit_card") {
          const digits = match[0].replace(/\D/g, "");
          if (digits.length < 13 || digits.length > 19 || !luhnValid(digits)) continue;
        }
        findings.push({
          category,
          path,
          preview: redactPreview(match[0])
        });
        break;
      }
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, i) => visit(item, `${path}[${i}]`));
      return;
    }
    if (node !== null && typeof node === "object") {
      for (const [key, child] of Object.entries(node)) {
        visit(child, `${path}.${key}`);
      }
    }
  };
  visit(value, basePath);
  return findings;
}
function syntheticDenyResult(toolName, findings) {
  return {
    decision: "DENY",
    ruleId: "dlp_preflight",
    reason: `Client-side DLP blocked "${toolName}": payload contains ${[...new Set(findings.map((f) => f.category))].join(", ")} (paths: ${findings.map((f) => f.path).join(", ")})`,
    signature: "dlp-preflight",
    latencyMs: 0
  };
}
var GuardrailPolicyDeniedError = class extends Error {
  constructor(toolName, evaluation) {
    super(
      `Guardrail blocked "${toolName}" (${evaluation.decision}): ${evaluation.reason || "Policy denied"}`
    );
    this.toolName = toolName;
    this.evaluation = evaluation;
    this.name = "GuardrailPolicyDeniedError";
  }
  toolName;
  evaluation;
};
var GuardrailAuthError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "GuardrailAuthError";
  }
};
function canonicalize(value) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => canonicalize(item));
  const obj = value;
  const sorted = {};
  for (const key of Object.keys(obj).sort()) {
    sorted[key] = canonicalize(obj[key]);
  }
  return sorted;
}
function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}
function toHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}
function base64UrlEncode(input) {
  let bytes;
  if (typeof input === "string") {
    bytes = new TextEncoder().encode(input);
  } else {
    bytes = input;
  }
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function pemToDer(pem) {
  const body = pem.replace(/-----BEGIN [^-]+-----/g, "").replace(/-----END [^-]+-----/g, "").replace(/\s+/g, "");
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
async function sha256Hex(value) {
  const data = new TextEncoder().encode(value);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return toHex(digest);
}
async function signCanonicalMessage(params) {
  const messageBytes = new TextEncoder().encode(params.canonicalMessage);
  try {
    const dynamicImport = new Function(
      "specifier",
      "return import(specifier)"
    );
    const nodeCrypto = await dynamicImport("node:crypto");
    const privKey = nodeCrypto.createPrivateKey(params.popPrivateKeyPem);
    const sig = nodeCrypto.sign(null, messageBytes, privKey);
    return {
      signature: base64UrlEncode(sig),
      signatureInput: buildSignatureInput(params)
    };
  } catch {
  }
  const key = await globalThis.crypto.subtle.importKey(
    "pkcs8",
    pemToDer(params.popPrivateKeyPem),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const sigBuffer = await globalThis.crypto.subtle.sign("Ed25519", key, messageBytes);
  return {
    signature: base64UrlEncode(new Uint8Array(sigBuffer)),
    signatureInput: buildSignatureInput(params)
  };
}
function buildSignatureInput(params) {
  return `sig1=("@method" "@path" "@agent-rsid" "@session-id" "@tool-name" "@environment" "@payload-hash" "@timestamp-ms" "@nonce");created=${Math.floor(params.timestampMs / 1e3)};keyid="${params.popPublicKeyFingerprint}";alg="ed25519"`;
}
function buildCanonicalHttpSignatureMessage(params) {
  return [
    `@method: ${params.method.toUpperCase()}`,
    `@path: ${params.path}`,
    `@agent-rsid: ${params.agentRsid}`,
    `@session-id: ${params.sessionId}`,
    `@tool-name: ${params.toolName}`,
    `@environment: ${params.environment}`,
    `@payload-hash: ${params.payloadHash}`,
    `@timestamp-ms: ${params.timestampMs}`,
    `@nonce: ${params.nonce}`
  ].join("\n");
}
var DispatchAgentGuard = class _DispatchAgentGuard {
  endpoint;
  basePath;
  apiKey;
  defaultAgentId;
  callerIdentityClass;
  mode;
  topology;
  useShortLivedTokens;
  tokenTtlSeconds;
  requireWorkloadProof;
  defaultDelegationChain;
  onApprovalRequired;
  dlpEnabled;
  extraHeaders;
  cachedWorkloadToken = null;
  constructor(config = {}) {
    this.endpoint = (config.endpoint || "https://rmiasin.raltecalv.com/api/guardrail").replace(/\/+$/, "");
    try {
      this.basePath = new URL(this.endpoint).pathname.replace(/\/+$/, "");
    } catch {
      this.basePath = "/api/guardrail";
    }
    this.apiKey = config.apiKey;
    this.defaultAgentId = config.agentId;
    this.callerIdentityClass = config.callerIdentityClass ?? "AIAGENT";
    this.mode = config.mode ?? "enforce";
    this.topology = config.topology ?? "in_process_sdk";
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
  static fromEnv(env = globalThis.process?.env ?? {}) {
    const apiKey = env.GUARDRAIL_API_KEY?.trim();
    const agentId = env.GUARDRAIL_AGENT_ID?.trim();
    if (!apiKey || !agentId) {
      throw new GuardrailAuthError(
        "Guardrail env setup requires GUARDRAIL_API_KEY (agk_live_...) and GUARDRAIL_AGENT_ID (agent slug, UUID, or AIAGENT RSID). Register an AIAGENT identity under Governed Entities to obtain them."
      );
    }
    const mode = env.GUARDRAIL_MODE?.trim().toLowerCase();
    return new _DispatchAgentGuard({
      apiKey,
      agentId,
      endpoint: env.GUARDRAIL_ENDPOINT?.trim() || void 0,
      mode: mode === "shadow" ? "shadow" : mode === "enforce" ? "enforce" : void 0
    });
  }
  /**
   * Connectivity + auth check. Returns Gate state summary; throws
   * GuardrailAuthError if the endpoint or credentials are bad.
   */
  async ping() {
    const state = await this.getState();
    return {
      ok: true,
      connection: state.connection,
      agentCount: Array.isArray(state.agents) ? state.agents.length : void 0
    };
  }
  baseHeaders(extra) {
    return {
      "Content-Type": "application/json",
      "x-caller-class": this.callerIdentityClass,
      ...this.extraHeaders,
      ...extra || {}
    };
  }
  apiKeyHeaders() {
    return this.apiKey ? { "x-guardrail-key": this.apiKey } : {};
  }
  resolveAgentId(agentId) {
    const resolved = String(agentId || this.defaultAgentId || "").trim();
    if (!resolved) {
      throw new GuardrailAuthError(
        "An agent identifier is required \u2014 pass `agentId` (agent slug, UUID, or bound AIAGENT RSID) to the DispatchAgentGuard config or per-call context. The Gate only executes for registered AIAGENT accounts."
      );
    }
    return resolved;
  }
  createNonce() {
    if (typeof globalThis.crypto?.randomUUID === "function") {
      return `nce_${globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    }
    return `nce_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
  }
  async request(path, init = {}) {
    const res = await fetch(`${this.endpoint}${path}`, {
      method: init.method ?? "POST",
      headers: this.baseHeaders({ ...this.apiKeyHeaders(), ...init.headers || {} }),
      body: init.body === void 0 ? void 0 : JSON.stringify(init.body)
    });
    const data = await res.json().catch(() => null);
    const deniedWithDecision = !res.ok && res.status === 403 && data !== null && "decision" in data;
    if (!res.ok && !deniedWithDecision) {
      throw new GuardrailAuthError(
        data?.error || `Guardrail request failed (${res.status}) for ${path}`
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
  async mintWorkloadToken(options) {
    const agentId = this.resolveAgentId(options?.agentId);
    const data = await this.request(
      "/tokens/mint",
      {
        body: {
          agentId,
          callerIdentityClass: this.callerIdentityClass,
          ttlSeconds: options?.ttlSeconds ?? this.tokenTtlSeconds,
          delegationChain: options?.delegationChain ?? this.defaultDelegationChain,
          scopeTools: options?.scopeTools,
          maxAmountCents: options?.maxAmountCents,
          environments: options?.environments
        },
        headers: this.apiKey ? { "x-guardrail-key": this.apiKey } : {}
      }
    );
    this.cachedWorkloadToken = data;
    return data;
  }
  async ensureWorkloadToken(agentId, delegationChain) {
    if (!this.useShortLivedTokens) return null;
    const nowMs = Date.now();
    if (this.cachedWorkloadToken && !delegationChain && Date.parse(this.cachedWorkloadToken.expiresAt) - nowMs > 15e3) {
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
  async signRequestHeaders(params) {
    const payloadHash = await sha256Hex(
      canonicalJson({
        toolName: params.toolName,
        arguments: params.args,
        actorId: params.actorId,
        environment: params.environment
      })
    );
    const canonicalMessage = buildCanonicalHttpSignatureMessage({
      method: "POST",
      path: params.reqPath,
      agentRsid: params.workload.agentRsid,
      sessionId: params.sessionId,
      toolName: params.toolName,
      environment: params.environment,
      payloadHash,
      timestampMs: params.timestampMs,
      nonce: params.nonce
    });
    const signed = await signCanonicalMessage({
      popPrivateKeyPem: params.workload.popPrivateKeyPem,
      popPublicKeyFingerprint: params.workload.popPublicKeyFingerprint,
      canonicalMessage,
      timestampMs: params.timestampMs
    });
    return {
      "x-workload-token": params.workload.workloadToken,
      "x-signature": signed.signature,
      "x-signature-input": signed.signatureInput
    };
  }
  /**
   * Policy evaluation through The Gate — returns the decision plus the signed
   * audit event reference. Throws GuardrailAuthError on transport/auth
   * failures; DENY decisions resolve normally (inspect `.decision`).
   */
  async evaluate(toolName, args, ctx, actionType) {
    const agentId = this.resolveAgentId(ctx.agentId);
    const nonce = this.createNonce();
    const timestampMs = Date.now();
    const env = ctx.environment ?? "prod";
    const actorId = ctx.actorId ?? "usr_operator_demo";
    const delegationChain = ctx.delegationChain ?? this.defaultDelegationChain;
    const workload = await this.ensureWorkloadToken(agentId, delegationChain);
    const proofHeaders = workload ? await this.signRequestHeaders({
      workload,
      reqPath: `${this.basePath}/evaluate`,
      sessionId: ctx.sessionId,
      toolName,
      environment: env,
      args,
      actorId,
      timestampMs,
      nonce
    }) : this.apiKeyHeaders();
    return this.request("/evaluate", {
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
        ctx: { ...ctx, agentId, callerIdentityClass: this.callerIdentityClass }
      }
    });
  }
  /**
   * Full 6-stage Gate pipeline (`/proxy/execute`): identity verification,
   * workload-token + HTTP-signature checks, context hydration, policy
   * evaluation, Ed25519 attestation, and scoped settlement mandate minting.
   */
  async execute(params) {
    const agentId = this.resolveAgentId(params.ctx?.agentId);
    const sessionId = params.ctx?.sessionId || `sess_${Date.now().toString(36)}`;
    const actorId = params.ctx?.actorId ?? "usr_operator_demo";
    const env = params.ctx?.environment ?? "prod";
    const args = params.arguments ?? {};
    const delegationChain = params.delegationChain ?? params.ctx?.delegationChain ?? this.defaultDelegationChain;
    const nonce = this.createNonce();
    const timestampMs = Date.now();
    if (this.dlpEnabled) {
      const findings = scanForSensitiveData(args, "arguments");
      if (findings.length > 0) {
        return syntheticDenyResult(params.toolName, findings);
      }
    }
    const workload = await this.ensureWorkloadToken(agentId, delegationChain);
    const proofHeaders = workload ? await this.signRequestHeaders({
      workload,
      reqPath: `${this.basePath}/proxy/execute`,
      sessionId,
      toolName: params.toolName,
      environment: env,
      args,
      actorId,
      timestampMs,
      nonce
    }) : this.apiKeyHeaders();
    return this.request("/proxy/execute", {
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
        requireWorkloadProof: params.requireWorkloadProof ?? this.requireWorkloadProof
      }
    });
  }
  wrapTool(toolName, handler, options) {
    return async (args, ctx) => {
      const mergedCtx = {
        agentId: ctx?.agentId || options?.defaultContext?.agentId || this.defaultAgentId || "",
        sessionId: ctx?.sessionId || options?.defaultContext?.sessionId || `sess_${Date.now()}`,
        actorId: ctx?.actorId || options?.defaultContext?.actorId,
        environment: ctx?.environment || options?.defaultContext?.environment || "prod",
        counterpartyId: ctx?.counterpartyId || options?.defaultContext?.counterpartyId,
        delegationChain: ctx?.delegationChain ?? options?.defaultContext?.delegationChain,
        metadata: { ...options?.defaultContext?.metadata, ...ctx?.metadata }
      };
      if (!String(mergedCtx.agentId).trim()) {
        const msg = "No agent identifier \u2014 configure `agentId` (slug/UUID/RSID) on DispatchAgentGuard or pass it in the call context.";
        if (options?.returnJsonString) {
          return JSON.stringify({ error: msg, decision: "DENY" });
        }
        throw new GuardrailAuthError(msg);
      }
      const returnDenied = (evalResult, msg) => {
        if (options?.returnJsonString) {
          return JSON.stringify({
            error: msg,
            decision: evalResult.decision,
            ruleId: evalResult.ruleId ?? null,
            approvalId: evalResult.approvalId ?? null
          });
        }
        throw new GuardrailPolicyDeniedError(toolName, evalResult);
      };
      const dlpOn = options?.dlp ?? this.dlpEnabled;
      if (dlpOn) {
        const findings = scanForSensitiveData(args, "args");
        if (findings.length > 0) {
          const denied = syntheticDenyResult(toolName, findings);
          return returnDenied(
            denied,
            denied.reason || `DLP pre-flight blocked "${toolName}".`
          );
        }
      }
      let evaluation;
      try {
        evaluation = await this.evaluate(toolName, args, mergedCtx, options?.actionType);
      } catch (err) {
        if (options?.returnJsonString) {
          return JSON.stringify({
            error: err instanceof Error ? err.message : `Guardrail rejected "${toolName}"`,
            decision: "DENY"
          });
        }
        throw err;
      }
      const execCtx = {
        decision: evaluation.decision,
        credentials: evaluation.injectedCredentials,
        attestationToken: evaluation.attestationToken ?? null,
        settlementMandateToken: evaluation.settlementMandateToken ?? null,
        auditId: evaluation.auditId
      };
      if (this.mode === "shadow") {
        const res = await handler(args, execCtx);
        return options?.returnJsonString ? JSON.stringify(res) : res;
      }
      if (evaluation.decision === "DENY") {
        return returnDenied(
          evaluation,
          `Action "${toolName}" blocked by policy: ${evaluation.reason || "Policy denied"}`
        );
      }
      if (evaluation.decision === "REQUIRE_APPROVAL") {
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
            reason: evaluation.reason || "Human approval required",
            expiresAt: new Date(Date.now() + 9e5).toISOString()
          });
          const approved = outcome === "APPROVED" || outcome === true;
          if (!approved) {
            return returnDenied(
              {
                ...evaluation,
                decision: "DENY",
                reason: `Approval request ${evaluation.approvalId} was REJECTED`
              },
              `Action "${toolName}" rejected by human approver (${evaluation.approvalId}).`
            );
          }
        } else {
          const status = await this.waitForApproval(evaluation.approvalId);
          if (status !== "APPROVED") {
            return returnDenied(
              {
                ...evaluation,
                decision: "DENY",
                reason: `Approval request ${evaluation.approvalId} ended with status ${status}`
              },
              `Action "${toolName}" ended with approval status ${status}.`
            );
          }
        }
      }
      if (evaluation.decision === "REQUIRE_APPROVAL" && evaluation.approvalId) {
        try {
          const redeemed = await this.redeemApproval(evaluation.approvalId, {
            agentId: mergedCtx.agentId
          });
          execCtx.credentials = {
            ...execCtx.credentials ?? {},
            ...redeemed.credentials
          };
          execCtx.attestationToken = redeemed.attestationToken;
          execCtx.auditId = redeemed.auditId;
        } catch {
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
  wrapModelTools(handlers, defaultContext) {
    const wrapped = {};
    for (const [toolName, handler] of Object.entries(handlers)) {
      wrapped[toolName] = this.wrapTool(toolName, handler, {
        defaultContext,
        returnJsonString: true
      });
    }
    return wrapped;
  }
  /**
   * Poll a human-in-the-loop approval until decided or expired.
   */
  async waitForApproval(approvalId, timeoutMs = 3e5, pollIntervalMs = 1500) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const approval = await this.request(
          `/approvals/${encodeURIComponent(approvalId)}`,
          { method: "GET" }
        );
        if (approval.status === "APPROVED") return "APPROVED";
        if (approval.status === "REJECTED") return "REJECTED";
        if (approval.status === "EXPIRED") return "EXPIRED";
      } catch {
      }
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
    return "EXPIRED";
  }
  /** Fetch a single approval record (status, decided_by, timestamps). */
  async getApproval(approvalId) {
    return this.request(
      `/approvals/${encodeURIComponent(approvalId)}`,
      { method: "GET" }
    );
  }
  /**
   * Governor-side approval decision. Requires a portal session access token
   * (CITIZEN/INSTITUTION governor or TIERFOUR adjudicator) — NOT the agent
   * API key. Agents cannot approve their own requests.
   */
  async decideApproval(approvalId, decision, options) {
    if (!options?.accessToken) {
      throw new GuardrailAuthError(
        "decideApproval requires a governor portal session accessToken."
      );
    }
    const res = await fetch(
      `${this.endpoint}/approvals/${encodeURIComponent(approvalId)}/decide`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${options.accessToken}`
        },
        body: JSON.stringify({
          decision,
          decidedBy: options.decidedBy
        })
      }
    );
    const data = await res.json().catch(() => null);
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
  async redeemApproval(approvalId, options) {
    const agentId = this.resolveAgentId(options?.agentId);
    const headers = {
      ...this.apiKeyHeaders(),
      "x-caller-class": this.callerIdentityClass
    };
    const wt = this.cachedWorkloadToken;
    if (wt && Date.parse(wt.expiresAt) > Date.now()) {
      headers["x-workload-token"] = wt.workloadToken;
    }
    const res = await fetch(
      `${this.endpoint}/approvals/${encodeURIComponent(approvalId)}/redeem`,
      {
        method: "POST",
        headers: this.baseHeaders(headers),
        body: JSON.stringify({
          agentId,
          callerIdentityClass: this.callerIdentityClass
        })
      }
    );
    const data = await res.json().catch(() => null);
    if (!res.ok || !data) {
      throw new GuardrailAuthError(
        String(data?.error ?? `Approval redemption failed (${res.status})`)
      );
    }
    return data;
  }
  /** Live Gate state: agents, policies, approvals, audit logs, metrics. */
  async getState() {
    const res = await fetch(`${this.endpoint}/state`, {
      headers: this.baseHeaders(this.apiKeyHeaders())
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data) {
      throw new GuardrailAuthError("Unable to load Gate state.");
    }
    return data;
  }
  /** Verify the hash-chained audit ledger integrity. */
  async verifyAuditChain() {
    return this.request("/audit/verify", { method: "GET" });
  }
  /** Download the SOC 2 audit export bundle (agents, policies, approvals, logs, verification). */
  async exportAudit() {
    return this.request("/audit/export", { method: "GET" });
  }
  /**
   * Replay recent audit traffic against a draft policy rule without
   * publishing it — returns what would newly be blocked, paused, or how much
   * spend it would have protected. Governor/policy-authoring tool; does not
   * mutate live rules.
   */
  async simulatePolicy(draft) {
    return this.request(
      "/policies/simulate",
      {
        body: {
          name: draft.name,
          priority: draft.priority,
          tool_pattern: draft.tool_pattern,
          action_type: draft.action_type,
          environments: draft.environments,
          conditions: draft.conditions,
          effect: draft.effect
        }
      }
    );
  }
  /**
   * Roll a policy back to its previous stored version. Governor-side control
   * plane — requires a portal session accessToken, not the agent API key.
   */
  async rollbackPolicy(policyId, options) {
    if (!options?.accessToken) {
      throw new GuardrailAuthError(
        "rollbackPolicy requires a governor portal session accessToken."
      );
    }
    const res = await fetch(
      `${this.endpoint}/policies/${encodeURIComponent(policyId)}/rollback`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${options.accessToken}`
        },
        body: JSON.stringify({ targetVersion: options.targetVersion })
      }
    );
    const data = await res.json().catch(() => null);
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
  createGuardedMcpTools(handlers, defaultContext) {
    const wrapped = this.wrapModelTools(handlers, defaultContext);
    const names = Object.keys(handlers);
    return {
      listTools: () => names.map((name) => ({
        name,
        description: `Guarded by The Gate \u2014 policy-enforced, audited, HITL-capable.`
      })),
      callTool: async (name, args, ctx) => {
        const fn = wrapped[name];
        if (!fn) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: `Unknown tool "${name}"`, decision: "DENY" })
              }
            ],
            isError: true
          };
        }
        try {
          const text = await fn(args, ctx);
          let parsed;
          try {
            parsed = JSON.parse(text);
          } catch {
            parsed = text;
          }
          const denied = parsed !== null && typeof parsed === "object" && parsed.decision === "DENY";
          return {
            content: [{ type: "text", text }],
            ...denied ? { isError: true } : {}
          };
        } catch (err) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error: err instanceof Error ? err.message : `Tool "${name}" failed`,
                  decision: "DENY"
                })
              }
            ],
            isError: true
          };
        }
      },
      tools: wrapped
    };
  }
};
var index_default = DispatchAgentGuard;
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  AgentGuardrail,
  DispatchAgentGuard,
  Guardrail,
  GuardrailAuthError,
  GuardrailPolicyDeniedError,
  scanForSensitiveData
});
