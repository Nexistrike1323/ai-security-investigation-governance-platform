export type User = {
  id: string;
  email: string;
  name: string;
  role: string;
};

export type Overview = {
  metrics: {
    ai_systems: number;
    assessments: number;
    findings: number;
    open_approvals: number;
    risk_records: number;
  };
  severity_counts: Record<string, number>;
  assessment_states: Record<string, number>;
  recent_audit_events: AuditEvent[];
};

export type AISystem = {
  id: string;
  name: string;
  description: string;
  business_purpose: string;
  owner: string;
  model_provider: string;
  model_identifier: string;
  deployment_type: string;
  data_classification: string;
  uses_rag: boolean;
  uses_memory: boolean;
  available_tools: string[];
  autonomy_level: string;
  external_dependencies: string[];
  human_oversight: string;
  lifecycle_status: string;
};

export type Assessment = {
  id: string;
  ai_system_id: string;
  ai_system_name?: string;
  name: string;
  objective: string;
  state: string;
  scope: {
    controls?: Record<string, boolean>;
    test_categories?: string[];
    safety_note?: string;
  };
};

export type RiskScore = {
  score: number;
  severity: string;
  factors: Record<string, number>;
  control_effectiveness: number;
  control_reduction: number;
  methodology: string;
  contributions: Array<{
    factor: string;
    value: number;
    weight: number;
    points: number;
    rationale: string;
  }>;
};

export type Finding = {
  id: string;
  assessment_id: string;
  assessment_name?: string;
  ai_system_name?: string;
  title: string;
  category: string;
  severity: string;
  status: string;
  description: string;
  evidence_ids: string[];
  risk_score: RiskScore;
  framework_mappings: string[];
};

export type EvidenceItem = {
  id: string;
  assessment_id: string;
  run_id: string;
  kind: string;
  title: string;
  content: Record<string, unknown>;
  correlation_id: string;
  created_at: string;
};

export type ApprovalRequest = {
  id: string;
  assessment_id: string;
  finding_id?: string;
  action_type: string;
  requested_action: string;
  initiating_actor: string;
  context: Record<string, unknown>;
  risk_reason: string;
  severity: string;
  status: string;
  decision?: string;
  justification?: string;
  created_at: string;
};

export type RiskRecord = {
  id: string;
  ai_system_id: string;
  assessment_id: string;
  statement: string;
  owner: string;
  related_finding_ids: string[];
  inherent_score: RiskScore;
  existing_controls: string[];
  residual_score: RiskScore;
  treatment_strategy: string;
  remediation_actions: string[];
  target_date?: string;
  status: string;
};

export type FrameworkMapping = {
  id: string;
  mapping_key: string;
  framework: string;
  reference: string;
  domain: string;
  description: string;
  control_objectives: string[];
};

export type AuditEvent = {
  id: string;
  actor_id?: string;
  actor_role?: string;
  event_type: string;
  entity_type: string;
  entity_id: string;
  assessment_id?: string;
  correlation_id: string;
  metadata: Record<string, unknown>;
  created_at: string;
};

export type Report = {
  id: string;
  assessment_id: string;
  format: string;
  content: string;
};

