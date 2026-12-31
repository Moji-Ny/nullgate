FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY crates/nullgate-proto/Cargo.toml crates/nullgate-proto/build.rs ./crates/nullgate-proto/
COPY crates/nullgate-core/Cargo.toml ./crates/nullgate-core/
COPY crates/nullgate-proxy/Cargo.toml ./crates/nullgate-proxy/
COPY crates/nullgate-cli/Cargo.toml ./crates/nullgate-cli/

RUN mkdir -p crates/nullgate-proto/src crates/nullgate-core/src crates/nullgate-proxy/src crates/nullgate-cli/src \
    && echo "pub fn stub() {}" > crates/nullgate-proto/src/lib.rs \
    && echo "pub fn stub() {}" > crates/nullgate-core/src/lib.rs \
    && echo "pub fn stub() {}" > crates/nullgate-proxy/src/lib.rs \
    && echo "fn main() {}" > crates/nullgate-cli/src/main.rs \
    && cargo build --release -p nullgate-cli \
    && rm -rf target/release/.fingerprint/nullgate-* target/release/deps/libnullgate* target/release/deps/nullgate*

COPY crates ./crates

RUN cargo clean --release -p nullgate-proto -p nullgate-core -p nullgate-proxy -p nullgate-cli \
    && rm -f target/release/nullgate target/release/nullgate-cli \
    && find crates -type f -name '*.rs' -exec touch {} + \
    && cargo build --release -p nullgate-cli \
    && (cp target/release/nullgate-cli /usr/local/bin/nullgate || cp target/release/nullgate /usr/local/bin/nullgate) \
    && strip /usr/local/bin/nullgate \
    && /usr/local/bin/nullgate --help | grep -q "proxy"

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 nullgate \
    && mkdir -p /var/lib/nullgate /etc/nullgate/policies \
    && chown -R nullgate:nullgate /var/lib/nullgate /etc/nullgate

COPY --from=builder /usr/local/bin/nullgate /usr/local/bin/nullgate
COPY policies /etc/nullgate/policies

USER nullgate
WORKDIR /var/lib/nullgate

ENV RUST_LOG=info
ENV NULLGATE_DB_PATH=/var/lib/nullgate/nullgate.db

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/nullgate"]
CMD ["proxy", "--bind", "0.0.0.0:8080", "--upstream", "http://target-agent:9001", "--policy", "/etc/nullgate/policies/prod-firewall.yaml", "--audit-log", "/var/lib/nullgate/firewall-audit.jsonl"]
