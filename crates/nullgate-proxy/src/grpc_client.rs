use nullgate_core::{
    CanonicalSegment, EscalationConfig, InspectionReport, SegmentRole, Severity, ThreatFinding,
    Verdict,
};
use nullgate_proto::nullgate::v1::{
    Direction as ProtoDirection, InspectPayloadRequest, PayloadSegment as ProtoSegment,
    SegmentRole as ProtoSegmentRole, Severity as ProtoSeverity, Verdict as ProtoVerdict,
    inspector_service_client::InspectorServiceClient,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tonic::Request;
use tonic::transport::{Channel, Endpoint};

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct GrpcEscalator {
    channel: Channel,
    timeout: Duration,
}

pub struct GrpcEscalationInput<'a> {
    pub direction: ProtoDirection,
    pub provider: &'a str,
    pub content: &'a str,
    pub segments: &'a [CanonicalSegment],
    pub model: Option<&'a str>,
    pub tenant_id: Option<&'a str>,
}

fn map_verdict(v: ProtoVerdict) -> Verdict {
    match v {
        ProtoVerdict::Block => Verdict::Block,
        ProtoVerdict::Redact => Verdict::Redact,
        ProtoVerdict::Audit => Verdict::Audit,
        ProtoVerdict::Allow | ProtoVerdict::Unspecified => Verdict::Allow,
    }
}

fn map_severity(s: ProtoSeverity) -> Severity {
    match s {
        ProtoSeverity::Critical => Severity::Critical,
        ProtoSeverity::High => Severity::High,
        ProtoSeverity::Medium => Severity::Medium,
        ProtoSeverity::Low | ProtoSeverity::Unspecified => Severity::Low,
    }
}

const fn map_segment_role(role: SegmentRole) -> ProtoSegmentRole {
    match role {
        SegmentRole::System => ProtoSegmentRole::System,
        SegmentRole::User => ProtoSegmentRole::User,
        SegmentRole::Assistant => ProtoSegmentRole::Assistant,
        SegmentRole::ToolCall => ProtoSegmentRole::ToolCall,
        SegmentRole::ToolResult => ProtoSegmentRole::ToolResult,
        SegmentRole::Unknown => ProtoSegmentRole::Unknown,
    }
}

impl GrpcEscalator {
    pub fn from_config(cfg: &EscalationConfig) -> Result<Self, String> {
        let timeout = Duration::from_millis(cfg.timeout_ms);
        let endpoint = Endpoint::from_shared(cfg.grpc_endpoint.clone())
            .map_err(|e| format!("invalid grpc endpoint: {e}"))?
            .connect_timeout(timeout)
            .timeout(timeout);

        Ok(Self {
            channel: endpoint.connect_lazy(),
            timeout,
        })
    }

    pub async fn escalate(&self, input: &GrpcEscalationInput<'_>) -> Result<InspectionReport, String> {
        let mut client = InspectorServiceClient::new(self.channel.clone());
        let mut metadata = HashMap::new();
        metadata.insert("provider".to_string(), input.provider.to_string());
        if let Some(model) = input.model {
            metadata.insert("model".to_string(), model.to_string());
        }
        if let Some(tenant) = input.tenant_id {
            metadata.insert("tenant_id".to_string(), tenant.to_string());
        }

        let proto_segments: Vec<ProtoSegment> = input
            .segments
            .iter()
            .map(|seg| ProtoSegment {
                role: map_segment_role(seg.role) as i32,
                text: seg.text.clone(),
            })
            .collect();

        let seq = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut request = Request::new(InspectPayloadRequest {
            request_id: format!("ng-{}-{seq}", std::process::id()),
            direction: input.direction as i32,
            agent_id: "nullgate-proxy".to_string(),
            content: input.content.to_string(),
            metadata,
            segments: proto_segments,
            model: input.model.unwrap_or_default().to_string(),
            tenant_id: input.tenant_id.unwrap_or_default().to_string(),
        });
        request.set_timeout(self.timeout);

        let response = client
            .inspect_payload(request)
            .await
            .map_err(|e| format!("grpc rpc error: {e}"))?
            .into_inner();

        let verdict = map_verdict(response.verdict());
        let findings = response
            .findings
            .into_iter()
            .map(|f| {
                let sev = map_severity(f.severity());
                ThreatFinding {
                    rule_id: f.rule_id,
                    category: f.category,
                    severity: sev,
                    confidence: f.confidence,
                    evidence: f.evidence,
                }
            })
            .collect();

        Ok(InspectionReport {
            verdict,
            risk_score: response.risk_score,
            findings,
            latency_us: response.latency_us,
        })
    }
}
