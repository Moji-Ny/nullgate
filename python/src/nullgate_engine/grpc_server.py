import argparse
import asyncio
import logging
import os

import grpc

from nullgate.v1 import inspection_pb2, inspection_pb2_grpc
from nullgate_engine.judge import SegmentInput, SegmentRoleName, evaluate_semantic

logger = logging.getLogger("nullgate.judge")

VERDICT_MAP = {
    "ALLOW": inspection_pb2.VERDICT_ALLOW,
    "BLOCK": inspection_pb2.VERDICT_BLOCK,
    "REDACT": inspection_pb2.VERDICT_REDACT,
    "AUDIT": inspection_pb2.VERDICT_AUDIT,
}

SEVERITY_MAP = {
    "LOW": inspection_pb2.SEVERITY_LOW,
    "MEDIUM": inspection_pb2.SEVERITY_MEDIUM,
    "HIGH": inspection_pb2.SEVERITY_HIGH,
    "CRITICAL": inspection_pb2.SEVERITY_CRITICAL,
}

ROLE_MAP: dict[int, SegmentRoleName] = {
    inspection_pb2.SEGMENT_ROLE_SYSTEM: "SYSTEM",
    inspection_pb2.SEGMENT_ROLE_USER: "USER",
    inspection_pb2.SEGMENT_ROLE_ASSISTANT: "ASSISTANT",
    inspection_pb2.SEGMENT_ROLE_TOOL_CALL: "TOOL_CALL",
    inspection_pb2.SEGMENT_ROLE_TOOL_RESULT: "TOOL_RESULT",
    inspection_pb2.SEGMENT_ROLE_UNKNOWN: "UNKNOWN",
}


class SemanticInspectorServicer(inspection_pb2_grpc.InspectorServiceServicer):
    async def InspectPayload(
        self,
        request: inspection_pb2.InspectPayloadRequest,
        context: grpc.aio.ServicerContext,
    ) -> inspection_pb2.InspectPayloadResponse:
        segments = [
            SegmentInput(role=ROLE_MAP.get(seg.role, "UNKNOWN"), text=seg.text)
            for seg in request.segments
        ]
        report = await evaluate_semantic(
            request.content,
            segments=segments if segments else None,
        )
        proto_findings = [
            inspection_pb2.ThreatFinding(
                rule_id=f.rule_id,
                category=f.category,
                severity=SEVERITY_MAP[f.severity],
                confidence=f.confidence,
                evidence=f.evidence,
            )
            for f in report.findings
        ]
        logger.info(
            "inspected request_id=%s provider=%s model=%s tenant=%s segments=%d "
            "verdict=%s findings=%d latency_us=%d",
            request.request_id,
            request.metadata.get("provider", "unknown"),
            request.model or request.metadata.get("model", "-"),
            request.tenant_id or request.metadata.get("tenant_id", "-"),
            len(segments),
            report.verdict,
            len(proto_findings),
            report.latency_us,
        )
        return inspection_pb2.InspectPayloadResponse(
            request_id=request.request_id,
            verdict=VERDICT_MAP[report.verdict],
            risk_score=report.risk_score,
            findings=proto_findings,
            redacted_content="",
            latency_us=report.latency_us,
        )


async def serve(host: str, port: int) -> None:
    server = grpc.aio.server()
    inspection_pb2_grpc.add_InspectorServiceServicer_to_server(
        SemanticInspectorServicer(), server
    )
    bind_addr = f"{host}:{port}"
    server.add_insecure_port(bind_addr)
    await server.start()
    logger.info("NullGate Semantic Judge gRPC listening on %s", bind_addr)
    await server.wait_for_termination()


def _default_bind() -> tuple[str, int]:
    raw = os.environ.get("NULLGATE_JUDGE_BIND", "127.0.0.1:50051").strip()
    if ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        if port_str.isdigit():
            return host or "127.0.0.1", int(port_str)
    return raw or "127.0.0.1", 50051


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    default_host, default_port = _default_bind()
    parser = argparse.ArgumentParser(description="NullGate Python Semantic Judge gRPC Server")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", type=int, default=default_port)
    args = parser.parse_args()
    asyncio.run(serve(args.host, args.port))


if __name__ == "__main__":
    main()
