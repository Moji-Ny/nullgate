# NullGate v5 — Clustered AI Security, Stateful Taint Guard, Compliance & FinOps Platform

NullGate is a high-performance, model-agnostic AI security gateway, stateful agentic firewall, FinOps controller, and continuous Red Teaming platform engineered in **Rust** and **Python**. It secures any LLM, streaming agent, or Model Context Protocol (MCP) server at **~3 µs fast-path latency**, scales horizontally across Kubernetes pods using **PostgreSQL + Redis**, and escalates obfuscated/semantic threats over structured HTTP/2 gRPC.

## Verified Fast-Path Performance (`just bench`)

Measured in release mode with active compliance rule packs across OpenAI, Anthropic, Gemini, and MCP payloads:

| Metric | Result |
|---|---|
| **Throughput** | **331,779 req/sec** |
| **Average Latency** | **2.89 µs** |
| **P50 Latency** | **3.02 µs** |
| **P95 Latency** | **3.21 µs** |
| **P99 Latency** | **3.41 µs** |

## Core Architecture & Capabilities (v5.1)

### 1. Horizontal Enterprise Clustering (PostgreSQL + Redis)
- **Distributed Redis State (`RedisStateStore`):** Synchronizes sliding-window RPM rate limits (atomic Lua `ZSET`), daily tenant USD/token budgets (atomic Lua `Hash`), and cross-node agentic session taint/Crescendo risk across all replicas, with `redis://` / `rediss://` TLS and configurable fail-closed/fail-open error handling (`NG-CLUSTER-001`).
- **Clustered PostgreSQL Telemetry (`PostgresStore`):** Persists firewall audit logs, FinOps totals, Red Team campaigns, and shared MCP baselines with `pg_advisory_xact_lock` to guarantee a single unbroken SHA-256 audit hash chain across concurrent Kubernetes pods (plus `sslmode=require|verify-ca|verify-full` TLS and credential masking).
- **Cluster Observability (`GET /v1/cluster/status`):** Exposes active `node_id`, backing stores (`postgres`/`sqlite`, `redis`/`in-memory`), masked connection targets, and entitlement status.

### 2. Universal Gateway, Live Streaming Transcoder & Circuit Breakers
- **Single Universal Endpoint (`POST /v1/universal/chat/completions`):** Supports both standard and **live `stream: true` SSE** requests using standard OpenAI Chat Completions format, transcoding live to **OpenAI**, **Anthropic Claude**, **Google Gemini**, and **Ollama** with split-token DLP inspection across streaming frames.
- **Drop-In Model Discovery (`GET /v1/universal/models`):** Tenant-scoped OpenAI-compatible catalog for OpenAI SDK, OpenWebUI, Cursor, and LangChain.
- **Cross-Provider Failover + Circuit Breakers:** Trips unhealthy upstreams (`Closed -> Open -> HalfOpen`) and fails over seamlessly with per-upstream `default_model` mapping.

### 3. Stateful Agentic Guard & Taint Tracking (`NG-AGENT-001`..`003`)
- **Cross-Turn & Cross-Node Lethal Trifecta Defense (`NG-AGENT-001`):** Tracks data taint on `x-nullgate-session` (tenant-isolated, synced via Redis in cluster mode). Reading sensitive sources blocks subsequent exfiltration sinks across MCP calls and LLM tool-call responses—even if turn 1 and turn 2 hit different pods.
- **Crescendo Multi-Turn Detection (`NG-AGENT-002`) & Tool Loop Limits (`NG-AGENT-003`):** Decaying cumulative risk tracking and per-session tool-call ceilings.

### 4. Regulated Compliance Packs, Signed Audit Bundles & FinOps
- **6 Built-In Compliance Packs:** `pii-standard`, `cloud-secrets`, `prompt-hardening`, `hipaa-phi`, `pci-dss`, and `eu-ai-act`, plus custom YAML regex/keyword rules with zero-downtime hot-reload (`POST /v1/admin/policy/reload` or `SIGHUP`).
- **Signed Audit Export (`GET /v1/compliance/export?format=json|csv`):** One-click compliance bundle with cryptographic hash-chain proof, OWASP LLM/Agentic coverage, FinOps breakdown, and `x-nullgate-bundle-sha256` digest.
- **FinOps & Persistent MCP Gateway (`NG-MCP-001`..`005`):** Exact multi-provider token/USD accounting, daily tenant budgets (`HTTP 402`), HMAC-SHA256 SIEM webhooks, offline Enterprise license issuance (`nullgate license-gen`), and persistent SHA-256 MCP rug-pull baselines.

### 5. Local `stdio` MCP Firewall (`nullgate mcp-wrap` & `nullgate mcp-protect`)
- **Transparent `stdio` Shim (`nullgate mcp-wrap`):** Protects local MCP servers in **Cursor**, **Claude Code**, **Claude Desktop**, **Windsurf**, and **VS Code** with zero proxy setup—keeping `stdout` strictly pure JSON-RPC 2.0 while routing security logs to `stderr`.
- **Bidirectional Protection & Persistent Baselines:** Blocks denied tools, dangerous arguments, path traversal, SSRF in `resources/read`, indirect prompt injection, poisoned `tools/list` definitions, and cross-restart rug pulls (`--baseline-file`), while auto-redacting secrets/PII in tool responses and enforcing `SessionGuard` taint chains (`policies/mcp-stdio-dev.yaml`).
- **One-Click Config Wrapper (`nullgate mcp-protect`):** Automatically wraps (with `.nullgate.bak` backup, `--dry-run`, and `--unwrap`) all local `stdio` servers inside `.cursor/mcp.json`, `.mcp.json`, or `claude_desktop_config.json` while skipping remote HTTP/SSE entries.
- **Non-Blocking Live Dashboard Telemetry:** Ships local `stdio` allow/block/redact events asynchronously to `POST /v1/telemetry/events` (`--telemetry-url` + `--telemetry-token` or `NULLGATE_ADMIN_TOKEN`) with graceful `SIGINT`/`SIGTERM` child cleanup.

## Quick Start

### Protect Local AI Coding Agents (Cursor, Claude Code, Claude Desktop)
Wrap all `stdio` MCP servers in one command using the developer preset (`policies/mcp-stdio-dev.yaml`):
```bash
# Preview changes safely before modifying your MCP config
nullgate mcp-protect --config ~/.cursor/mcp.json \
  --policy policies/mcp-stdio-dev.yaml \
  --baseline-file ~/.nullgate/mcp-baselines.json \
  --telemetry-url http://127.0.0.1:8080 \
  --dry-run

# Apply protection (automatically creates ~/.cursor/mcp.json.nullgate.bak)
nullgate mcp-protect --config ~/.cursor/mcp.json \
  --policy policies/mcp-stdio-dev.yaml \
  --baseline-file ~/.nullgate/mcp-baselines.json \
  --telemetry-url http://127.0.0.1:8080

# Revert back to original commands anytime
nullgate mcp-protect --config ~/.cursor/mcp.json --unwrap
```

Or wrap a single server manually inside `.cursor/mcp.json` / `.mcp.json`:
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "nullgate",
      "args": [
        "mcp-wrap",
        "--server-name", "filesystem",
        "--policy", "policies/mcp-stdio-dev.yaml",
        "--baseline-file", "~/.nullgate/mcp-baselines.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    }
  }
}
```

### Single-Node Production Stack (SQLite WAL)
```bash
just prod-up
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/v1/cluster/status
```

### Multi-Node Enterprise Cluster Stack (PostgreSQL 16 + Redis 7 + 2 Proxy Nodes)
```bash
just cluster-up
curl http://127.0.0.1:8080/v1/cluster/status
curl http://127.0.0.1:8081/v1/cluster/status
just loadtest
just cluster-down
```

Open the live v5 SOC, Cluster, Compliance & FinOps dashboard at `http://127.0.0.1:8080/dashboard`.

## API Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | `GET` | Liveness & readiness probe |
| `/metrics` | `GET` | Prometheus / OpenMetrics exposition |
| `/dashboard` | `GET` | Embedded live v5 SOC, Cluster, Compliance & FinOps dashboard |
| `/v1/cluster/status` | `GET` | Active node ID, PostgreSQL/Redis backends & masked targets |
| `/v1/universal/chat/completions` | `POST` | Model-agnostic chat & SSE streaming transcoder with failover |
| `/v1/universal/models` | `GET` | Drop-in OpenAI-compatible model catalog (tenant-scoped) |
| `/v1/routes` | `GET` | Active upstreams, protocols, models, auth & circuit breakers |
| `/v1/sessions` | `GET` | Active stateful agent sessions, risk scores & taints |
| `/v1/finops/summary` | `GET` | Token & USD spend breakdown by tenant and model |
| `/v1/compliance/audit/verify` | `GET` | Cryptographic SHA-256 audit hash-chain verification |
| `/v1/compliance/export` | `GET` | Signed JSON/CSV compliance audit bundle (`?format=json\|csv`) |
| `/v1/license` | `GET` | Active Open-Core / Enterprise entitlement status |
| `/v1/admin/policy/reload` | `POST` | Fail-safe hot-reload of active YAML policy |
| `/v1/inspect` | `POST` | Direct payload inspection API |
| `/v1/mcp/baselines` | `GET` | Persisted canonical SHA-256 MCP tool baselines |
| `/v1/telemetry/summary` | `GET` | Aggregated firewall, latency, policy & campaign metrics |
| `/v1/telemetry/events` | `GET` / `POST` | Filterable recent firewall events & external `mcp-stdio` ingestion |
| `/v1/telemetry/campaigns` | `GET` / `POST` | Red Team campaign history & ingestion |

## SDKs, CI/CD & Kubernetes

- **Python SDK:** `python/src/nullgate_engine/client.py` (sync + streaming + compliance/cluster APIs)
- **TypeScript SDK:** [`sdk/ts/`](sdk/ts/README.md) (zero-dependency Node 18+ ESM client)
- **CI/CD:** `.github/workflows/ci.yml` & `.github/workflows/release.yml`
- **Kubernetes:** [`deploy/k8s/nullgate.yaml`](deploy/k8s/nullgate.yaml) (HPA, Downward API `NULLGATE_NODE_ID`, PostgreSQL/Redis secret hooks)

## Verification

```bash
just doctor
just verify
just bench
```

## License

Apache-2.0
