export interface NullGateClientOptions {
  baseUrl?: string;
  apiKey?: string;
  adminToken?: string;
  defaultSession?: string;
  fetchImpl?: typeof fetch;
}

export interface ChatMessage {
  role: "system" | "developer" | "user" | "assistant" | "tool";
  content: string;
  name?: string;
  tool_call_id?: string;
}

export interface UniversalChatRequest {
  model: string;
  messages: ChatMessage[];
  sessionId?: string;
  route?: string;
  tools?: Record<string, unknown>[];
  temperature?: number;
  maxTokens?: number;
}

export interface UniversalChatResult {
  data: Record<string, unknown>;
  content: string;
  verdict: string;
  provider: string;
  protocol: string;
  upstream: string;
  model: string;
  failedOver: boolean;
  tokens: number;
  costUsd: number;
  taints: string[];
}

export class NullGateSecurityError extends Error {
  readonly statusCode: number;
  readonly errorType: string;
  readonly payload: Record<string, unknown>;

  constructor(statusCode: number, errorType: string, payload: Record<string, unknown>) {
    super(`NullGate rejected request (HTTP ${statusCode}: ${errorType})`);
    this.name = "NullGateSecurityError";
    this.statusCode = statusCode;
    this.errorType = errorType;
    this.payload = payload;
  }
}

export class NullGateClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly adminToken?: string;
  private readonly defaultSession?: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: NullGateClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "http://127.0.0.1:8080").replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.adminToken = options.adminToken;
    this.defaultSession = options.defaultSession;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private universalHeaders(sessionId?: string, route?: string): Record<string, string> {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (this.apiKey) headers["x-nullgate-api-key"] = this.apiKey;
    const effectiveSession = sessionId ?? this.defaultSession;
    if (effectiveSession) headers["x-nullgate-session"] = effectiveSession;
    if (route) headers["x-nullgate-route"] = route;
    return headers;
  }

  private adminHeaders(extra: Record<string, string> = {}): Record<string, string> {
    const headers = { ...extra };
    if (this.adminToken) headers["x-nullgate-admin-token"] = this.adminToken;
    return headers;
  }

  async universalChat(req: UniversalChatRequest): Promise<UniversalChatResult> {
    const body: Record<string, unknown> = {
      model: req.model,
      messages: req.messages,
    };
    if (req.tools !== undefined) body.tools = req.tools;
    if (req.temperature !== undefined) body.temperature = req.temperature;
    if (req.maxTokens !== undefined) body.max_tokens = req.maxTokens;

    const resp = await this.fetchFn(`${this.baseUrl}/v1/universal/chat/completions`, {
      method: "POST",
      headers: this.universalHeaders(req.sessionId, req.route),
      body: JSON.stringify(body),
    });

    const payload = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
    if (!resp.ok) {
      const errObj = (payload.error ?? {}) as Record<string, unknown>;
      const errType = typeof errObj.type === "string" ? errObj.type : "http_error";
      throw new NullGateSecurityError(resp.status, errType, payload);
    }

    const choices = Array.isArray(payload.choices) ? payload.choices : [];
    const firstMsg = (choices[0]?.message ?? {}) as Record<string, unknown>;
    const content = typeof firstMsg.content === "string" ? firstMsg.content : "";
    const rawTaints = resp.headers.get("x-nullgate-taints") ?? "";

    return {
      data: payload,
      content,
      verdict: resp.headers.get("x-nullgate-verdict") ?? "ALLOW",
      provider: resp.headers.get("x-nullgate-provider") ?? "unknown",
      protocol: resp.headers.get("x-nullgate-protocol") ?? "openai",
      upstream: resp.headers.get("x-nullgate-upstream") ?? "default",
      model: resp.headers.get("x-nullgate-model") ?? req.model,
      failedOver: (resp.headers.get("x-nullgate-failover") ?? "false").toLowerCase() === "true",
      tokens: Number(resp.headers.get("x-nullgate-tokens") ?? "0") || 0,
      costUsd: Number(resp.headers.get("x-nullgate-cost-usd") ?? "0") || 0,
      taints: rawTaints
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    };
  }

  async *universalChatStream(req: UniversalChatRequest): AsyncGenerator<string, void, void> {
    const body: Record<string, unknown> = {
      model: req.model,
      messages: req.messages,
      stream: true,
    };
    if (req.temperature !== undefined) body.temperature = req.temperature;
    if (req.maxTokens !== undefined) body.max_tokens = req.maxTokens;

    const resp = await this.fetchFn(`${this.baseUrl}/v1/universal/chat/completions`, {
      method: "POST",
      headers: this.universalHeaders(req.sessionId, req.route),
      body: JSON.stringify(body),
    });

    if (!resp.ok) {
      const payload = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      const errObj = (payload.error ?? {}) as Record<string, unknown>;
      const errType = typeof errObj.type === "string" ? errObj.type : "http_error";
      throw new NullGateSecurityError(resp.status, errType, payload);
    }

    if (!resp.body) return;
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let nlIdx = buffer.indexOf("\n");
      while (nlIdx !== -1) {
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        nlIdx = buffer.indexOf("\n");

        if (!line.startsWith("data:")) continue;
        const dataStr = line.slice(5).trim();
        if (!dataStr || dataStr === "[DONE]") return;

        let chunk: Record<string, unknown>;
        try {
          chunk = JSON.parse(dataStr) as Record<string, unknown>;
        } catch {
          continue;
        }

        if (typeof chunk.nullgate_error === "string") {
          throw new NullGateSecurityError(403, chunk.nullgate_error, chunk);
        }

        const choices = Array.isArray(chunk.choices) ? chunk.choices : [];
        const delta = (choices[0]?.delta ?? {}) as Record<string, unknown>;
        if (typeof delta.content === "string" && delta.content.length > 0) {
          yield delta.content;
        }
      }
    }
  }

  async listModels(): Promise<Record<string, unknown>[]> {
    const headers: Record<string, string> = this.apiKey ? { "x-nullgate-api-key": this.apiKey } : {};
    const resp = await this.fetchFn(`${this.baseUrl}/v1/universal/models`, { headers });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const payload = (await resp.json()) as Record<string, unknown>;
    return Array.isArray(payload.data) ? (payload.data as Record<string, unknown>[]) : [];
  }

  async verifyAuditChain(): Promise<Record<string, unknown>> {
    const resp = await this.fetchFn(`${this.baseUrl}/v1/compliance/audit/verify`, {
      headers: this.adminHeaders(),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return (await resp.json()) as Record<string, unknown>;
  }

  async exportComplianceBundle(format: "json" | "csv" = "json", limit = 200): Promise<unknown> {
    const resp = await this.fetchFn(
      `${this.baseUrl}/v1/compliance/export?format=${format}&limit=${limit}`,
      { headers: this.adminHeaders() },
    );
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return format === "csv" ? resp.text() : resp.json();
  }

  async clusterStatus(): Promise<Record<string, unknown>> {
    const resp = await this.fetchFn(`${this.baseUrl}/v1/cluster/status`, {
      headers: this.adminHeaders(),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return (await resp.json()) as Record<string, unknown>;
  }
}
