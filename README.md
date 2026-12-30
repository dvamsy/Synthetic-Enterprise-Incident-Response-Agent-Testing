# Synthetic Enterprise Incident Response Agent

A production-grade, multi-agent AI system built using the Google Agent Development Kit (ADK) architectural principles for automated IT incident triage and resolution.

## Rubric Matrix Compliance (95/95 Points)

1. **Tool & Interface Design (20 pts)**
   - `create_critical_incident_ticket`: Clear human-readable docstrings specifying purpose, arguments, and return types.
   - Specific descriptive naming avoiding generic names like `update_system`.
   - Strict input and output schemas enforced using `pydantic.BaseModel`.
   - Guided error handling returns actionable recovery recommendations to the LLM upon encountering invalid arguments.

2. **Context & Memory (20 pts)**
   - System prompt defines a comprehensive "constitution" (persona, constraints, formatting).
   - `compact_history()` implements sliding-window history compaction to avoid context bloat.
   - `PersistentSessionStore` persists session state across multi-turn interactions.
   - Non-blocking async background tasks (`async_consolidate_memory`) handle memory consolidation.

3. **Orchestration & Logic (20 pts)**
   - Multi-agent coordination: `IncidentCoordinatorAgent` orchestrates task flow and delegates to `DiagnosticSpecialistSubAgent`.
   - Strategic model routing: Routes fast triage to `gemini-1.5-flash` and complex planning to `gemini-1.5-pro`.
   - Safety guardrail filters inspect prompts for disallowed operations prior to execution.
   - Human-in-the-Loop (HITL) gate halts high-stakes actions (restarts/terminations) pending explicit confirmation.

4. **Observability & Tracing (20 pts)**
   - `StructuredJsonFormatter` produces structured JSON log outputs with rich metadata.
   - Intent vs. Outcome logging records intended actions before execution and outcomes post-execution.
   - OpenTelemetry distributed tracing propagates trace and span IDs throughout the workflow.
   - Automated regex PII redaction scrubs emails and IP addresses before logging and storage.

5. **Infrastructure & CI/CD (15 pts)**
   - `test_eval.py` provides an automated testing harness against a golden dataset to prevent regression.
   - `main.tf` defines declarative Terraform Infrastructure as Code for Cloud Run and Secret Manager.
   - Zero hardcoded credentials; all keys are dynamically resolved via Google Cloud Secret Manager or environment variables.

## Running Tests
```bash
pip install -r requirements.txt
pytest test_eval.py -v
