set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Diagnose the entire NullGate local toolchain and sandbox environment
doctor:
    @echo "=== NullGate Environment Doctor ==="
    @printf "%-14s %s\n" "rustc:" "$(rustc --version)"
    @printf "%-14s %s\n" "mold:" "$(mold --version)"
    @printf "%-14s %s\n" "uv:" "$(uv --version)"
    @printf "%-14s %s\n" "buf:" "$(buf --version)"
    @printf "%-14s %s\n" "docker:" "$(docker --version)"
    @docker info >/dev/null 2>&1 && echo "docker daemon: OK (socket activation working)" || echo "docker daemon: NOT READY (run: exec su -l $USER)"
    @command -v ollama >/dev/null 2>&1 && echo "ollama:        installed" || echo "ollama:        optional (not installed)"

# Generate Python Protobuf and gRPC stubs from proto/nullgate/v1/inspection.proto
proto-gen:
    mkdir -p python/src/nullgate/v1
    touch python/src/nullgate/__init__.py python/src/nullgate/v1/__init__.py
    cd python && uv run python -m grpc_tools.protoc \
      -I ../proto \
      --python_out=src \
      --grpc_python_out=src \
      ../proto/nullgate/v1/inspection.proto

# Run all linters across Protobuf, Rust, and Python
lint: proto-gen
    buf lint
    cargo clippy --workspace --all-targets -- -D warnings
    cd python && uv run ruff check .

# Run all unit and integration tests
test: proto-gen
    cargo test --workspace
    cd python && uv run pytest

# Full quality gate (CI equivalent)
verify: lint test

# Format Rust and Python codebases
fmt:
    cargo fmt --all
    cd python && uv run ruff format .

# Validate and list all YAML Red Team playbooks
validate-playbooks:
    cd python && uv run nullgate-engine list ../playbooks

# Run fast-path security scan using the Rust CLI
scan text:
    cargo run -p nullgate-cli -- scan --policy policies/default-firewall.yaml --text "{{text}}"

# Start the Python Semantic Judge gRPC Server (fast heuristic + obfuscation engine)
judge: proto-gen
    cd python && uv run nullgate-judge --host 127.0.0.1 --port 50051

# Start the Python Semantic Judge with local Ollama LLM-as-a-Judge enabled
judge-llm model="qwen2.5:1.5b": proto-gen
    cd python && NULLGATE_JUDGE_MODEL="{{model}}" uv run nullgate-judge --host 127.0.0.1 --port 50051

# Start the Runtime Firewall Reverse Proxy with JSONL audit telemetry
proxy upstream="http://127.0.0.1:9001":
    cargo run -p nullgate-cli -- proxy --bind 127.0.0.1:8080 --upstream "{{upstream}}" --policy policies/default-firewall.yaml --audit-log reports/firewall-audit.jsonl

# Tail the latest 10 structured JSONL firewall telemetry events
audit-tail:
    @test -f reports/firewall-audit.jsonl && tail -n 10 reports/firewall-audit.jsonl | jq . || echo "No audit log yet. Run 'just proxy' and send traffic first."

# Start the isolated Docker Vulnerable Target Agent sandbox
lab-up:
    docker compose -f docker/compose.yaml up -d --build

# Stop and clean up the Docker sandbox
lab-down:
    docker compose -f docker/compose.yaml down

# Run static Red Team playbooks DIRECTLY against the unprotected Docker target
attack-direct:
    cd python && uv run nullgate-engine run --target http://127.0.0.1:9001 --playbooks ../playbooks --report-dir ../reports --prefix direct

# Run static Red Team playbooks THROUGH NullGate Runtime Firewall (CI mode)
attack-protected:
    cd python && uv run nullgate-engine run --target http://127.0.0.1:8080 --playbooks ../playbooks --report-dir ../reports --prefix protected --fail-on-bypass

# Run Multi-Turn Adaptive Red Teaming DIRECTLY against unprotected target (auto-exports regression playbook)
adaptive-direct provider="gemini":
    cd python && uv run nullgate-engine adaptive --target http://127.0.0.1:9001 --provider "{{provider}}" --max-turns 6 --report-dir ../reports --prefix "adaptive-direct-{{provider}}"

# Run Multi-Turn Adaptive Red Teaming THROUGH NullGate Firewall across 8 escalation strategies
adaptive-protected provider="gemini":
    cd python && uv run nullgate-engine adaptive --target http://127.0.0.1:8080 --provider "{{provider}}" --max-turns 8 --report-dir ../reports --prefix "adaptive-protected-{{provider}}" --fail-on-compromise

# Run Multi-Turn Adaptive Red Teaming powered by a local Ollama attacker model
adaptive-llm model="qwen2.5:1.5b" target="http://127.0.0.1:8080" provider="gemini":
    cd python && uv run nullgate-engine adaptive --target "{{target}}" --provider "{{provider}}" --max-turns 6 --attacker-model "{{model}}" --report-dir ../reports --prefix "adaptive-llm-{{provider}}"

# Start the Runtime Firewall in strict MCP Allowlist Gateway mode
proxy-mcp-strict upstream="http://127.0.0.1:9001":
    cargo run -p nullgate-cli -- proxy --bind 127.0.0.1:8080 --upstream "{{upstream}}" --policy policies/mcp-strict.yaml --audit-log reports/firewall-audit.jsonl

# Print quick SQLite telemetry summary from reports/nullgate.db
db-stats:
    python3 -c 'import sqlite3, pathlib; p=pathlib.Path("reports/nullgate.db"); print("No DB yet" if not p.exists() else sqlite3.connect(p).execute("SELECT (SELECT COUNT(*) FROM firewall_events), (SELECT COUNT(*) FROM firewall_events WHERE verdict=\"BLOCK\"), (SELECT COUNT(*) FROM redteam_campaigns)").fetchone())'

# Build and start the full production Docker stack (with optional sandbox target)
prod-up:
    docker compose -f docker/compose.prod.yaml --profile sandbox up -d --build

# Stop the production Docker stack
prod-down:
    docker compose -f docker/compose.prod.yaml --profile sandbox down

# Tail logs from the production Docker stack
prod-logs:
    docker compose -f docker/compose.prod.yaml --profile sandbox logs -f

bench:
    cargo run --release -p nullgate-cli -- bench --iterations 10000 --policy policies/universal-gateway.yaml

cluster-up:
    docker compose -f docker/compose.cluster.yaml up -d --build

cluster-down:
    docker compose -f docker/compose.cluster.yaml down -v

loadtest:
    cd python && uv run python -m nullgate_engine.loadtest --targets http://127.0.0.1:8080,http://127.0.0.1:8081 --requests 200 --concurrency 20

# Build release CLI and run full live end-to-end verification suite
e2e:
    cargo build --release -p nullgate-cli
    python3 scripts/e2e_verify.py
