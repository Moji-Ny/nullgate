# ADR-001: Dual-Plane Architecture (Rust Data Plane + Python Control Plane)

## Status
Accepted

## Context
NullGate must inspect LLM and AI-agent traffic at runtime with sub-millisecond overhead while also orchestrating adaptive, LLM-driven Red Teaming campaigns and semantic evaluations.

## Decision
1. **Data Plane (Rust):** Owns the CLI, reverse proxy, deterministic fast-path scanners, policy enforcement, and telemetry streaming.
2. **Control Plane (Python + uv):** Owns attack playbooks, multi-turn Red Team agents, LLM-as-a-Judge evaluators, and reporting.
3. **Contract (Protobuf / gRPC via buf):** Provides versioned, strongly-typed, low-latency IPC between both planes so the system scales seamlessly from local CLI to distributed SaaS.
