# Contributing to NullGate

Contributions to core firewall rules, protocol adapters, Red Team playbooks, and SDKs are welcome.

## Local Setup & Verification

```bash
just doctor
just verify
just bench
```

## Guidelines

1. Keep the Rust fast-path allocation-light and covered by unit/integration tests.
2. All Pull Requests must pass `just verify` (`buf lint`, `cargo clippy -- -D warnings`, `cargo test`, `ruff check`, and `pytest`).
3. New Red Team bypass techniques should include a reproducible YAML playbook under `playbooks/`.
4. Follow Conventional Commits (`feat(...)`, `fix(...)`, `docs(...)`).
