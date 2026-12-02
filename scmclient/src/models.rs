// =============================================================================
// models.rs — test definitions and results as the agent receives and sends them
//
// The protocol's message types (UnsignedPayload, SignedRequest,
// SignedResponse) live in scmcommon::protocol, shared with scmproxy.
// =============================================================================
use serde::{Serialize, Deserialize};

// =========================
// TESTS
// =========================

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Test {
    pub id: Option<i64>,
    pub name: String,
    pub description: Option<String>,
    pub rational: Option<String>,
    pub remediation: Option<String>,
    pub severity: Option<String>,
    pub filter: Option<String>,
    pub app_filter: Option<String>,
    pub conditions: Vec<TestCondition>,
    pub applicability: Option<Vec<TestCondition>>,
}


#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TestCondition {
    pub id: i64,
    pub tenant_id: String,
    pub test_id: i64,
    pub r#type: String,
    pub element: String,
    pub input: String,
    pub selement: String,
    pub condition: Option<String>,
    pub sinput: Option<String>,
}


// =========================
// RESULTS
// =========================

#[derive(Debug, Serialize, Deserialize)]
pub struct ComplianceResult {
    pub client_id: i64,
    pub organization: String,
    pub test_id: i64,
    pub result: String, // "PASS", "FAIL", or "NA"
    /// Container runtime ID (e.g. Docker's sha256 container ID) when this
    /// result is per-container. Omitted for host-level results. Server
    /// resolves to containers.id via (host_system_id, runtime_id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_runtime_id: Option<String>,
    /// Per-condition evidence (JSON array of ConditionOutcome) explaining the
    /// verdict — which conditions matched/failed and a generic, content-free
    /// note. Omitted when absent so old servers ignore the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// See UnsignedPayload. Results share the heartbeat's increasing clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at_ms: Option<i64>,
}

