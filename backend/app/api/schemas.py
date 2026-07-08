from __future__ import annotations

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    email: str
    password: str


class CreateAISystemRequest(BaseModel):
    name: str
    description: str
    business_purpose: str
    owner: str
    model_provider: str = "MockProvider"
    model_identifier: str = "deterministic-secgov-001"
    deployment_type: str = "Internal web app"
    data_classification: str = "Confidential"
    uses_rag: bool = True
    uses_memory: bool = True
    available_tools: list[str] = Field(default_factory=list)
    autonomy_level: str = "Human approved tool execution"
    external_dependencies: list[str] = Field(default_factory=list)
    human_oversight: str = "Governance reviewer approval for high-risk actions."
    lifecycle_status: str = "Pilot"


class CreateAssessmentRequest(BaseModel):
    ai_system_id: str
    name: str
    objective: str
    state: str = "Draft"
    scope: dict = Field(default_factory=dict)


class TransitionAssessmentRequest(BaseModel):
    target_state: str
    reason: str = "Lifecycle transition requested."


class ApprovalDecisionRequest(BaseModel):
    decision: str
    justification: str


class CreateRiskFromFindingRequest(BaseModel):
    owner: str | None = None
    treatment_strategy: str = "mitigate"
    target_date: str | None = None
    remediation_actions: list[str] = Field(default_factory=list)


class GenerateReportRequest(BaseModel):
    assessment_id: str

