import type {
  AISystem,
  ApprovalRequest,
  Assessment,
  AuditEvent,
  EvidenceItem,
  Finding,
  FrameworkMapping,
  Overview,
  Report,
  RiskRecord,
  User
} from "../types";

const API_URL = import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000";

async function request<T>(path: string, token?: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  let response: Response;
  try {
    response = await fetch(`${API_URL}${path}`, { ...options, headers });
  } catch (error) {
    throw new Error(`Network request failed for ${path}: ${error instanceof Error ? error.message : "unknown error"}`);
  }
  if (!response.ok) {
    const error = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(`${path}: ${error.detail ?? "Request failed"}`);
  }
  return response.json() as Promise<T>;
}

export async function login(email: string, password: string) {
  return request<{ token: string; user: User; expires_at: string }>("/api/auth/login", undefined, {
    method: "POST",
    body: JSON.stringify({ email, password })
  });
}

export const api = {
  me: (token: string) => request<User>("/api/auth/me", token),
  overview: (token: string) => request<Overview>("/api/overview", token),
  systems: (token: string) => request<AISystem[]>("/api/ai-systems", token),
  createSystem: (token: string, body: Partial<AISystem>) =>
    request<AISystem>("/api/ai-systems", token, { method: "POST", body: JSON.stringify(body) }),
  assessments: (token: string) => request<Assessment[]>("/api/assessments", token),
  runAssessment: (token: string, assessmentId: string) =>
    request<{ run_id: string; finding_count: number; evidence_count: number; approval_request_count: number }>(
      `/api/assessments/${assessmentId}/run`,
      token,
      { method: "POST" }
    ),
  assessmentFindings: (token: string, assessmentId: string) =>
    request<Finding[]>(`/api/assessments/${assessmentId}/findings`, token),
  evidence: (token: string, assessmentId: string) =>
    request<EvidenceItem[]>(`/api/assessments/${assessmentId}/evidence`, token),
  findings: (token: string) => request<Finding[]>("/api/findings", token),
  approvals: (token: string) => request<ApprovalRequest[]>("/api/approvals", token),
  decideApproval: (token: string, approvalId: string, decision: string, justification: string) =>
    request<ApprovalRequest>(`/api/approvals/${approvalId}/decision`, token, {
      method: "POST",
      body: JSON.stringify({ decision, justification })
    }),
  risks: (token: string) => request<RiskRecord[]>("/api/risks", token),
  createRisk: (token: string, findingId: string) =>
    request<RiskRecord>(`/api/risks/from-finding/${findingId}`, token, {
      method: "POST",
      body: JSON.stringify({ treatment_strategy: "mitigate" })
    }),
  mappings: (token: string) => request<FrameworkMapping[]>("/api/framework-mappings", token),
  audit: (token: string, assessmentId?: string) =>
    request<AuditEvent[]>(`/api/audit-events${assessmentId ? `?assessment_id=${assessmentId}` : ""}`, token),
  generateReport: (token: string, assessmentId: string) =>
    request<Report>("/api/reports", token, {
      method: "POST",
      body: JSON.stringify({ assessment_id: assessmentId })
    })
};
