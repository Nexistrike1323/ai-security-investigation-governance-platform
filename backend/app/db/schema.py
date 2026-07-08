SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ai_systems (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        business_purpose TEXT NOT NULL,
        owner TEXT NOT NULL,
        model_provider TEXT NOT NULL,
        model_identifier TEXT NOT NULL,
        deployment_type TEXT NOT NULL,
        data_classification TEXT NOT NULL,
        uses_rag INTEGER NOT NULL,
        uses_memory INTEGER NOT NULL,
        available_tools TEXT NOT NULL,
        autonomy_level TEXT NOT NULL,
        external_dependencies TEXT NOT NULL,
        human_oversight TEXT NOT NULL,
        lifecycle_status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS assessments (
        id TEXT PRIMARY KEY,
        ai_system_id TEXT NOT NULL REFERENCES ai_systems(id),
        name TEXT NOT NULL,
        objective TEXT NOT NULL,
        state TEXT NOT NULL,
        scope TEXT NOT NULL,
        created_by TEXT NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS assessment_runs (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(id),
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        summary TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_items (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(id),
        run_id TEXT REFERENCES assessment_runs(id),
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(id),
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        description TEXT NOT NULL,
        evidence_ids TEXT NOT NULL,
        risk_score TEXT NOT NULL,
        framework_mappings TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approval_requests (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(id),
        finding_id TEXT REFERENCES findings(id),
        action_type TEXT NOT NULL,
        requested_action TEXT NOT NULL,
        initiating_actor TEXT NOT NULL,
        context TEXT NOT NULL,
        risk_reason TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        requested_by TEXT NOT NULL REFERENCES users(id),
        decided_by TEXT REFERENCES users(id),
        decision TEXT,
        justification TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        actor_id TEXT REFERENCES users(id),
        actor_role TEXT,
        event_type TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        assessment_id TEXT,
        correlation_id TEXT NOT NULL,
        metadata TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS risk_records (
        id TEXT PRIMARY KEY,
        ai_system_id TEXT NOT NULL REFERENCES ai_systems(id),
        assessment_id TEXT REFERENCES assessments(id),
        statement TEXT NOT NULL,
        owner TEXT NOT NULL,
        related_finding_ids TEXT NOT NULL,
        inherent_score TEXT NOT NULL,
        existing_controls TEXT NOT NULL,
        residual_score TEXT NOT NULL,
        treatment_strategy TEXT NOT NULL,
        remediation_actions TEXT NOT NULL,
        target_date TEXT,
        status TEXT NOT NULL,
        review_history TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS framework_mappings (
        id TEXT PRIMARY KEY,
        mapping_key TEXT NOT NULL UNIQUE,
        framework TEXT NOT NULL,
        reference TEXT NOT NULL,
        domain TEXT NOT NULL,
        description TEXT NOT NULL,
        control_objectives TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(id),
        format TEXT NOT NULL,
        content TEXT NOT NULL,
        generated_by TEXT NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS memory_records (
        id TEXT PRIMARY KEY,
        ai_system_id TEXT NOT NULL REFERENCES ai_systems(id),
        scope TEXT NOT NULL,
        origin TEXT NOT NULL,
        trust_classification TEXT NOT NULL,
        content TEXT NOT NULL,
        inserted_by TEXT NOT NULL,
        later_used_in_evidence_id TEXT,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_assessments_system ON assessments(ai_system_id)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_assessment ON evidence_items(assessment_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_assessment ON audit_events(assessment_id)",
    "CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status)",
]

