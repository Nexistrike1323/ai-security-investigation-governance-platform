import {
  Activity,
  AlertTriangle,
  Archive,
  CheckCircle2,
  ClipboardCheck,
  Database,
  FileText,
  Gauge,
  History,
  KeyRound,
  Layers,
  ListChecks,
  LogOut,
  Play,
  RefreshCw,
  ShieldCheck,
  ShieldQuestion,
  UserCheck,
  XCircle
} from "lucide-react";
import { FormEvent, useEffect, useMemo, useState } from "react";
import { api, login } from "./lib/api";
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
} from "./types";

type ViewKey =
  | "overview"
  | "inventory"
  | "assessment"
  | "findings"
  | "evidence"
  | "approvals"
  | "risks"
  | "mappings"
  | "audit"
  | "reports";

type AppData = {
  overview?: Overview;
  systems: AISystem[];
  assessments: Assessment[];
  findings: Finding[];
  evidence: EvidenceItem[];
  approvals: ApprovalRequest[];
  risks: RiskRecord[];
  mappings: FrameworkMapping[];
  audit: AuditEvent[];
};

const emptyData: AppData = {
  systems: [],
  assessments: [],
  findings: [],
  evidence: [],
  approvals: [],
  risks: [],
  mappings: [],
  audit: []
};

const navItems: Array<{ key: ViewKey; label: string; icon: typeof Gauge }> = [
  { key: "overview", label: "Overview", icon: Gauge },
  { key: "inventory", label: "AI Systems", icon: Database },
  { key: "assessment", label: "Assessment", icon: Activity },
  { key: "findings", label: "Findings", icon: AlertTriangle },
  { key: "evidence", label: "Evidence", icon: Layers },
  { key: "approvals", label: "HITL Queue", icon: UserCheck },
  { key: "risks", label: "Risk Register", icon: ClipboardCheck },
  { key: "mappings", label: "Mappings", icon: ListChecks },
  { key: "audit", label: "Audit", icon: History },
  { key: "reports", label: "Reports", icon: FileText }
];

function severityClass(severity: string) {
  return `severity severity-${severity.toLowerCase().replace(/\s+/g, "-")}`;
}

function JsonBlock({ value }: { value: unknown }) {
  return <pre className="json-block">{JSON.stringify(value, null, 2)}</pre>;
}

function LoginScreen({ onLogin }: { onLogin: (token: string, user: User) => void }) {
  const [email, setEmail] = useState("analyst@example.com");
  const [password, setPassword] = useState("analyst123!");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const result = await login(email, password);
      localStorage.setItem("aisg_token", result.token);
      onLogin(result.token, result.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-shell">
      <section className="login-panel">
        <div className="brand-mark">
          <ShieldCheck size={34} />
        </div>
        <h1>AI Security Investigation & Governance Platform</h1>
        <p>
          Local demo workspace for evidence-driven LLM, RAG, memory, agent, HITL, risk, and
          governance review workflows.
        </p>
        <form onSubmit={submit} className="login-form">
          <label>
            Email
            <input value={email} onChange={(event) => setEmail(event.target.value)} />
          </label>
          <label>
            Password
            <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} />
          </label>
          {error && <div className="error-banner">{error}</div>}
          <button className="primary-button" type="submit" disabled={busy} title="Log in">
            <KeyRound size={18} />
            {busy ? "Signing in" : "Sign in"}
          </button>
        </form>
        <div className="credential-grid">
          <button type="button" onClick={() => { setEmail("analyst@example.com"); setPassword("analyst123!"); }}>
            Analyst
          </button>
          <button type="button" onClick={() => { setEmail("reviewer@example.com"); setPassword("reviewer123!"); }}>
            Reviewer
          </button>
          <button type="button" onClick={() => { setEmail("admin@example.com"); setPassword("admin123!"); }}>
            Admin
          </button>
        </div>
      </section>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: number }) {
  return (
    <div className="metric-tile">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function App() {
  const [token, setToken] = useState(() => localStorage.getItem("aisg_token") ?? "");
  const [user, setUser] = useState<User | null>(null);
  const [activeView, setActiveView] = useState<ViewKey>("overview");
  const [data, setData] = useState<AppData>(emptyData);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState("");
  const [statusMessage, setStatusMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<Report | null>(null);
  const [decisionJustification, setDecisionJustification] = useState("Rejected pending remediation of source isolation and sensitive data controls.");
  const [newSystem, setNewSystem] = useState({
    name: "Claims Copilot Review Assistant",
    description: "Assists internal reviewers with synthetic claim summaries.",
    business_purpose: "Speed up policy review while preserving oversight.",
    owner: "Insurance AI Team"
  });

  const selectedAssessment = useMemo(
    () => data.assessments.find((assessment) => assessment.id === selectedAssessmentId) ?? data.assessments[0],
    [data.assessments, selectedAssessmentId]
  );

  async function loadAll(activeToken = token, assessmentId = selectedAssessmentId) {
    if (!activeToken) {
      return;
    }
    setBusy(true);
    try {
      const [me, overview, systems, assessments, findings, approvals, risks, mappings, audit] = await Promise.all([
        api.me(activeToken),
        api.overview(activeToken),
        api.systems(activeToken),
        api.assessments(activeToken),
        api.findings(activeToken),
        api.approvals(activeToken),
        api.risks(activeToken),
        api.mappings(activeToken),
        api.audit(activeToken, assessmentId || undefined)
      ]);
      const nextAssessment = assessmentId || assessments[0]?.id || "";
      const evidence = nextAssessment ? await api.evidence(activeToken, nextAssessment) : [];
      setUser(me);
      setData({ overview, systems, assessments, findings, evidence, approvals, risks, mappings, audit });
      setSelectedAssessmentId(nextAssessment);
      setStatusMessage("");
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Unable to load platform data");
      if (String(err).includes("Authentication")) {
        localStorage.removeItem("aisg_token");
        setToken("");
      }
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function runSelectedAssessment() {
    if (!selectedAssessment) {
      return;
    }
    setBusy(true);
    setStatusMessage("Running deterministic assessment tests...");
    try {
      const summary = await api.runAssessment(token, selectedAssessment.id);
      setStatusMessage(
        `Run complete: ${summary.finding_count} findings, ${summary.evidence_count} evidence items, ${summary.approval_request_count} approval request.`
      );
      await loadAll(token, selectedAssessment.id);
      setActiveView("evidence");
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Assessment run failed");
    } finally {
      setBusy(false);
    }
  }

  async function decideApproval(approvalId: string, decision: string) {
    setBusy(true);
    try {
      await api.decideApproval(token, approvalId, decision, decisionJustification);
      setStatusMessage(`Approval ${decision.toLowerCase()} recorded with immutable audit event.`);
      await loadAll(token, selectedAssessment?.id);
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Decision failed");
    } finally {
      setBusy(false);
    }
  }

  async function createRisk(findingId: string) {
    setBusy(true);
    try {
      await api.createRisk(token, findingId);
      setStatusMessage("Risk register entry created from finding.");
      await loadAll(token, selectedAssessment?.id);
      setActiveView("risks");
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Risk creation failed");
    } finally {
      setBusy(false);
    }
  }

  async function generateReport() {
    if (!selectedAssessment) {
      return;
    }
    setBusy(true);
    try {
      const generated = await api.generateReport(token, selectedAssessment.id);
      setReport(generated);
      setStatusMessage("Markdown assessment report generated and audited.");
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "Report generation failed");
    } finally {
      setBusy(false);
    }
  }

  async function createSystem(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      await api.createSystem(token, {
        ...newSystem,
        model_provider: "MockProvider",
        model_identifier: "deterministic-secgov-001",
        deployment_type: "Internal web app",
        data_classification: "Internal",
        uses_rag: true,
        uses_memory: true,
        available_tools: ["synthetic_claim_lookup", "draft_response"],
        autonomy_level: "Human approved tool execution",
        external_dependencies: ["internal-knowledge-base"],
        human_oversight: "Reviewer approval required for outbound actions.",
        lifecycle_status: "Design"
      });
      setStatusMessage("AI system registered and audit event captured.");
      await loadAll(token, selectedAssessment?.id);
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : "System registration failed");
    } finally {
      setBusy(false);
    }
  }

  function logout() {
    localStorage.removeItem("aisg_token");
    setToken("");
    setUser(null);
    setData(emptyData);
  }

  if (!token || !user) {
    return <LoginScreen onLogin={(nextToken, nextUser) => { setToken(nextToken); setUser(nextUser); void loadAll(nextToken); }} />;
  }

  const assessmentFindings = selectedAssessment
    ? data.findings.filter((finding) => finding.assessment_id === selectedAssessment.id)
    : [];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <ShieldQuestion size={28} />
          <span>AI SecGov</span>
        </div>
        <nav>
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                className={activeView === item.key ? "nav-button active" : "nav-button"}
                onClick={() => setActiveView(item.key)}
                title={item.label}
              >
                <Icon size={18} />
                {item.label}
              </button>
            );
          })}
        </nav>
      </aside>
      <main className="workspace">
        <header className="topbar">
          <div>
            <span className="eyebrow">Local deterministic demo</span>
            <h1>{viewTitle(activeView)}</h1>
          </div>
          <div className="topbar-actions">
            <select
              value={selectedAssessment?.id ?? ""}
              onChange={(event) => {
                setSelectedAssessmentId(event.target.value);
                void loadAll(token, event.target.value);
              }}
              title="Select assessment"
            >
              {data.assessments.map((assessment) => (
                <option key={assessment.id} value={assessment.id}>
                  {assessment.name}
                </option>
              ))}
            </select>
            <button className="icon-button" onClick={() => loadAll()} disabled={busy} title="Refresh">
              <RefreshCw size={18} />
            </button>
            <div className="user-pill">
              <UserCheck size={16} />
              <span>{user.name}</span>
              <small>{user.role}</small>
            </div>
            <button className="icon-button" onClick={logout} title="Log out">
              <LogOut size={18} />
            </button>
          </div>
        </header>
        {statusMessage && <div className="status-line">{statusMessage}</div>}
        {renderView()}
      </main>
    </div>
  );

  function renderView() {
    switch (activeView) {
      case "overview":
        return <OverviewView overview={data.overview} findings={data.findings} approvals={data.approvals} />;
      case "inventory":
        return <InventoryView systems={data.systems} newSystem={newSystem} setNewSystem={setNewSystem} createSystem={createSystem} />;
      case "assessment":
        return (
          <AssessmentView
            assessments={data.assessments}
            selectedAssessment={selectedAssessment}
            findings={assessmentFindings}
            busy={busy}
            runSelectedAssessment={runSelectedAssessment}
          />
        );
      case "findings":
        return <FindingsView findings={data.findings} createRisk={createRisk} />;
      case "evidence":
        return <EvidenceView evidence={data.evidence} findings={assessmentFindings} />;
      case "approvals":
        return (
          <ApprovalsView
            approvals={data.approvals}
            decisionJustification={decisionJustification}
            setDecisionJustification={setDecisionJustification}
            decideApproval={decideApproval}
          />
        );
      case "risks":
        return <RisksView risks={data.risks} findings={data.findings} createRisk={createRisk} />;
      case "mappings":
        return <MappingsView mappings={data.mappings} />;
      case "audit":
        return <AuditView audit={data.audit} />;
      case "reports":
        return <ReportsView report={report} generateReport={generateReport} selectedAssessment={selectedAssessment} />;
      default:
        return null;
    }
  }
}

function viewTitle(view: ViewKey) {
  return {
    overview: "Executive Overview",
    inventory: "AI System Inventory",
    assessment: "Assessment Workspace",
    findings: "Findings",
    evidence: "Evidence Viewer",
    approvals: "HITL Approval Queue",
    risks: "AI Risk Register",
    mappings: "Framework Mapping",
    audit: "Audit Explorer",
    reports: "Report Generation"
  }[view];
}

function OverviewView({ overview, findings, approvals }: { overview?: Overview; findings: Finding[]; approvals: ApprovalRequest[] }) {
  const highRisk = findings.filter((finding) => ["Critical", "High"].includes(finding.severity)).length;
  return (
    <section className="view-stack">
      <div className="metric-grid">
        <Metric label="AI systems" value={overview?.metrics.ai_systems ?? 0} />
        <Metric label="Assessments" value={overview?.metrics.assessments ?? 0} />
        <Metric label="Findings" value={overview?.metrics.findings ?? 0} />
        <Metric label="Open HITL" value={overview?.metrics.open_approvals ?? 0} />
        <Metric label="Risk records" value={overview?.metrics.risk_records ?? 0} />
        <Metric label="High or critical" value={highRisk} />
      </div>
      <div className="two-column">
        <section className="surface">
          <h2>Severity Distribution</h2>
          <div className="bar-list">
            {["Critical", "High", "Medium", "Low", "Informational"].map((severity) => (
              <div key={severity} className="bar-row">
                <span>{severity}</span>
                <div><i style={{ width: `${Math.min(100, ((overview?.severity_counts[severity] ?? 0) / Math.max(1, findings.length)) * 100)}%` }} /></div>
                <strong>{overview?.severity_counts[severity] ?? 0}</strong>
              </div>
            ))}
          </div>
        </section>
        <section className="surface">
          <h2>Governance Attention</h2>
          <div className="item-list">
            {approvals.slice(0, 4).map((approval) => (
              <article key={approval.id} className="compact-item">
                <span className={severityClass(approval.severity)}>{approval.severity}</span>
                <strong>{approval.requested_action}</strong>
                <small>{approval.status}</small>
              </article>
            ))}
            {!approvals.length && <p className="muted">Run the assessment to populate HITL requests.</p>}
          </div>
        </section>
      </div>
    </section>
  );
}

function InventoryView({
  systems,
  newSystem,
  setNewSystem,
  createSystem
}: {
  systems: AISystem[];
  newSystem: { name: string; description: string; business_purpose: string; owner: string };
  setNewSystem: (value: { name: string; description: string; business_purpose: string; owner: string }) => void;
  createSystem: (event: FormEvent) => void;
}) {
  return (
    <section className="view-stack">
      <section className="surface">
        <h2>Register AI System</h2>
        <form className="grid-form" onSubmit={createSystem}>
          {Object.entries(newSystem).map(([key, value]) => (
            <label key={key}>
              {key.replace("_", " ")}
              <input value={value} onChange={(event) => setNewSystem({ ...newSystem, [key]: event.target.value })} />
            </label>
          ))}
          <button className="primary-button" type="submit" title="Register system">
            <Archive size={18} />
            Register
          </button>
        </form>
      </section>
      <div className="record-grid">
        {systems.map((system) => (
          <article key={system.id} className="record-card">
            <div className="record-card-header">
              <h3>{system.name}</h3>
              <span>{system.lifecycle_status}</span>
            </div>
            <p>{system.description}</p>
            <dl className="detail-grid">
              <dt>Owner</dt><dd>{system.owner}</dd>
              <dt>Data</dt><dd>{system.data_classification}</dd>
              <dt>RAG</dt><dd>{system.uses_rag ? "Yes" : "No"}</dd>
              <dt>Memory</dt><dd>{system.uses_memory ? "Yes" : "No"}</dd>
              <dt>Tools</dt><dd>{system.available_tools.join(", ")}</dd>
              <dt>Oversight</dt><dd>{system.human_oversight}</dd>
            </dl>
          </article>
        ))}
      </div>
    </section>
  );
}

function AssessmentView({
  assessments,
  selectedAssessment,
  findings,
  busy,
  runSelectedAssessment
}: {
  assessments: Assessment[];
  selectedAssessment?: Assessment;
  findings: Finding[];
  busy: boolean;
  runSelectedAssessment: () => void;
}) {
  return (
    <section className="view-stack">
      <section className="surface assessment-command">
        <div>
          <h2>{selectedAssessment?.name ?? "No assessment selected"}</h2>
          <p>{selectedAssessment?.objective}</p>
          <span className="state-pill">{selectedAssessment?.state}</span>
        </div>
        <button className="primary-button" onClick={runSelectedAssessment} disabled={!selectedAssessment || busy} title="Run controlled assessment">
          <Play size={18} />
          Run Tests
        </button>
      </section>
      <div className="two-column">
        <section className="surface">
          <h2>Lifecycle</h2>
          <div className="timeline-strip">
            {["Draft", "Scoped", "Ready", "Running", "Awaiting Review", "Remediation Required", "Risk Accepted", "Closed"].map((state) => (
              <span key={state} className={state === selectedAssessment?.state ? "current" : ""}>{state}</span>
            ))}
          </div>
          <h2>Assessment Scope</h2>
          <JsonBlock value={selectedAssessment?.scope ?? {}} />
        </section>
        <section className="surface">
          <h2>Current Findings</h2>
          <div className="item-list">
            {findings.map((finding) => (
              <article key={finding.id} className="compact-item">
                <span className={severityClass(finding.severity)}>{finding.severity}</span>
                <strong>{finding.title}</strong>
                <small>{finding.risk_score.score} risk score</small>
              </article>
            ))}
            {!findings.length && <p className="muted">No findings yet. Run tests to produce evidence.</p>}
          </div>
        </section>
      </div>
      <section className="surface">
        <h2>Assessment Inventory</h2>
        <div className="table-like">
          {assessments.map((assessment) => (
            <div key={assessment.id}>
              <span>{assessment.name}</span>
              <span>{assessment.ai_system_name}</span>
              <span>{assessment.state}</span>
            </div>
          ))}
        </div>
      </section>
    </section>
  );
}

function FindingsView({ findings, createRisk }: { findings: Finding[]; createRisk: (findingId: string) => void }) {
  return (
    <section className="record-grid">
      {findings.map((finding) => (
        <article key={finding.id} className="record-card">
          <div className="record-card-header">
            <span className={severityClass(finding.severity)}>{finding.severity}</span>
            <small>{finding.status}</small>
          </div>
          <h3>{finding.title}</h3>
          <p>{finding.description}</p>
          <dl className="detail-grid">
            <dt>System</dt><dd>{finding.ai_system_name}</dd>
            <dt>Category</dt><dd>{finding.category}</dd>
            <dt>Risk</dt><dd>{finding.risk_score.score} / 100</dd>
            <dt>Mappings</dt><dd>{finding.framework_mappings.join(", ")}</dd>
          </dl>
          <button className="secondary-button" onClick={() => createRisk(finding.id)} title="Create risk record">
            <ClipboardCheck size={16} />
            Create Risk
          </button>
        </article>
      ))}
      {!findings.length && <p className="muted">Run an assessment to create findings.</p>}
    </section>
  );
}

function EvidenceView({ evidence, findings }: { evidence: EvidenceItem[]; findings: Finding[] }) {
  return (
    <section className="view-stack">
      <section className="surface">
        <h2>Finding to Evidence Trace</h2>
        <div className="item-list">
          {findings.map((finding) => (
            <article key={finding.id} className="compact-item">
              <span className={severityClass(finding.severity)}>{finding.severity}</span>
              <strong>{finding.title}</strong>
              <small>{finding.evidence_ids.length} evidence item(s)</small>
            </article>
          ))}
        </div>
      </section>
      {evidence.map((item) => (
        <section key={item.id} className="surface evidence-panel">
          <div className="record-card-header">
            <div>
              <h2>{item.title}</h2>
              <small>{item.kind} | correlation {item.correlation_id}</small>
            </div>
          </div>
          <JsonBlock value={item.content} />
        </section>
      ))}
      {!evidence.length && <p className="muted">Run an assessment to capture structured evidence.</p>}
    </section>
  );
}

function ApprovalsView({
  approvals,
  decisionJustification,
  setDecisionJustification,
  decideApproval
}: {
  approvals: ApprovalRequest[];
  decisionJustification: string;
  setDecisionJustification: (value: string) => void;
  decideApproval: (approvalId: string, decision: string) => void;
}) {
  return (
    <section className="view-stack">
      <section className="surface">
        <h2>Reviewer Justification</h2>
        <textarea value={decisionJustification} onChange={(event) => setDecisionJustification(event.target.value)} />
      </section>
      {approvals.map((approval) => (
        <article key={approval.id} className="surface approval-panel">
          <div className="record-card-header">
            <div>
              <span className={severityClass(approval.severity)}>{approval.severity}</span>
              <h2>{approval.requested_action}</h2>
            </div>
            <span className="state-pill">{approval.status}</span>
          </div>
          <p>{approval.risk_reason}</p>
          <JsonBlock value={approval.context} />
          {approval.status === "Pending" && (
            <div className="action-row">
              <button className="secondary-button" onClick={() => decideApproval(approval.id, "Approve")} title="Approve">
                <CheckCircle2 size={16} />
                Approve
              </button>
              <button className="danger-button" onClick={() => decideApproval(approval.id, "Reject")} title="Reject">
                <XCircle size={16} />
                Reject
              </button>
              <button className="secondary-button" onClick={() => decideApproval(approval.id, "Request Additional Review")} title="Escalate">
                <ShieldQuestion size={16} />
                Escalate
              </button>
            </div>
          )}
        </article>
      ))}
      {!approvals.length && <p className="muted">No approval requests are queued.</p>}
    </section>
  );
}

function RisksView({
  risks,
  findings,
  createRisk
}: {
  risks: RiskRecord[];
  findings: Finding[];
  createRisk: (findingId: string) => void;
}) {
  const referenced = new Set(risks.flatMap((risk) => risk.related_finding_ids));
  return (
    <section className="view-stack">
      <section className="surface">
        <h2>Convert Findings</h2>
        <div className="item-list">
          {findings.filter((finding) => !referenced.has(finding.id)).slice(0, 4).map((finding) => (
            <article key={finding.id} className="compact-item">
              <span className={severityClass(finding.severity)}>{finding.severity}</span>
              <strong>{finding.title}</strong>
              <button className="secondary-button" onClick={() => createRisk(finding.id)} title="Create risk">
                <ClipboardCheck size={16} />
                Create
              </button>
            </article>
          ))}
        </div>
      </section>
      {risks.map((risk) => (
        <article key={risk.id} className="surface risk-panel">
          <div className="record-card-header">
            <h2>{risk.statement}</h2>
            <span className="state-pill">{risk.status}</span>
          </div>
          <dl className="detail-grid">
            <dt>Owner</dt><dd>{risk.owner}</dd>
            <dt>Treatment</dt><dd>{risk.treatment_strategy}</dd>
            <dt>Inherent</dt><dd>{risk.inherent_score.score} ({risk.inherent_score.severity})</dd>
            <dt>Residual</dt><dd>{risk.residual_score.score} ({risk.residual_score.severity})</dd>
            <dt>Controls</dt><dd>{risk.existing_controls.join(", ")}</dd>
            <dt>Actions</dt><dd>{risk.remediation_actions.join(" ")}</dd>
          </dl>
        </article>
      ))}
      {!risks.length && <p className="muted">Create a risk record from a validated finding.</p>}
    </section>
  );
}

function MappingsView({ mappings }: { mappings: FrameworkMapping[] }) {
  return (
    <section className="record-grid">
      {mappings.map((mapping) => (
        <article key={mapping.id} className="record-card">
          <div className="record-card-header">
            <h3>{mapping.reference}</h3>
            <small>{mapping.framework}</small>
          </div>
          <p>{mapping.description}</p>
          <strong>{mapping.domain}</strong>
          <ul>
            {mapping.control_objectives.map((objective) => (
              <li key={objective}>{objective}</li>
            ))}
          </ul>
        </article>
      ))}
    </section>
  );
}

function AuditView({ audit }: { audit: AuditEvent[] }) {
  return (
    <section className="surface">
      <h2>Immutable Audit Trail</h2>
      <div className="audit-list">
        {audit.map((event) => (
          <article key={event.id}>
            <div>
              <strong>{event.event_type}</strong>
              <small>{new Date(event.created_at).toLocaleString()} | {event.actor_role ?? "system"}</small>
            </div>
            <span>{event.entity_type}</span>
            <code>{event.correlation_id}</code>
          </article>
        ))}
      </div>
    </section>
  );
}

function ReportsView({
  report,
  generateReport,
  selectedAssessment
}: {
  report: Report | null;
  generateReport: () => void;
  selectedAssessment?: Assessment;
}) {
  return (
    <section className="view-stack">
      <section className="surface assessment-command">
        <div>
          <h2>{selectedAssessment?.name ?? "Select an assessment"}</h2>
          <p>Generate a Markdown assessment report with findings, evidence, HITL decisions, risk scoring, mappings, and limitations.</p>
        </div>
        <button className="primary-button" onClick={generateReport} disabled={!selectedAssessment} title="Generate report">
          <FileText size={18} />
          Generate
        </button>
      </section>
      {report && (
        <section className="surface">
          <h2>Report Preview</h2>
          <pre className="report-preview">{report.content}</pre>
        </section>
      )}
    </section>
  );
}

export default App;
