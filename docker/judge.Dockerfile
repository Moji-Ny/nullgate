FROM python:3.13-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /app
COPY proto /proto
COPY python/pyproject.toml python/uv.loc[k] ./

RUN uv sync --no-dev --no-install-project

COPY python/src ./src

RUN uv sync --no-dev \
    && mkdir -p src/nullgate/v1 \
    && touch src/nullgate/__init__.py src/nullgate/v1/__init__.py \
    && uv run --no-dev --with grpcio-tools python -m grpc_tools.protoc \
        -I /proto \
        --python_out=src \
        --grpc_python_out=src \
        /proto/nullgate/v1/inspection.proto

FROM python:3.13-slim-bookworm AS runtime

RUN useradd --create-home --uid 10001 nullgate

WORKDIR /app
COPY --from=builder --chown=nullgate:nullgate /app/.venv /app/.venv
COPY --from=builder --chown=nullgate:nullgate /app/src /app/src

USER nullgate

ENV PATH="/app/.venv/bin:$PATH"
ENV PYTHONPATH="/app/src"
ENV PYTHONUNBUFFERED=1
ENV NULLGATE_JUDGE_BIND="0.0.0.0:50051"

EXPOSE 50051

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 50051), 2); s.close()" || exit 1

CMD ["python3", "-m", "nullgate_engine.grpc_server"]
