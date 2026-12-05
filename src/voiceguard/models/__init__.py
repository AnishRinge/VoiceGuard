"""Pydantic data contracts and domain schemas for VoiceGuard."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator


class Speaker(StrEnum):
    """Speaker roles in a conversation."""

    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class EventType(StrEnum):
    """Types of conversation events."""

    UTTERANCE = "utterance"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    VERIFICATION = "verification"
    ESCALATION = "escalation"
    DISCLOSURE = "disclosure"
    HOLD = "hold"
    TRANSFER = "transfer"
    METADATA = "metadata"


class ConversationStatus(StrEnum):
    """Lifecycle status of a conversation."""

    ACTIVE = "active"
    COMPLETED = "completed"
    ABANDONED = "abandoned"
    TRANSFERRED = "transferred"
    ON_HOLD = "on_hold"
    ERROR = "error"


class Severity(StrEnum):
    """Severity levels for policy violations."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionMethod(StrEnum):
    """Method used to detect a policy violation."""

    PATTERN_MATCH = "pattern_match"
    SEQUENCE_ANALYSIS = "sequence_analysis"
    CONTEXT_AWARE = "context_aware"
    HEURISTIC = "heuristic"


class ConversationEvent(BaseModel):
    """A single event within a conversation."""

    event_id: str = Field(..., min_length=1, description="Unique identifier for this event")
    conversation_id: str = Field(..., min_length=1, description="Parent conversation identifier")
    timestamp: datetime = Field(..., description="Event timestamp in UTC")
    speaker: Speaker = Field(..., description="Speaker role")
    event_type: EventType = Field(..., description="Type of event")
    content: str = Field(default="", description="Event content or transcript text")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional structured data")

    @field_validator("event_id", "conversation_id")
    @classmethod
    def validate_non_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Field cannot be empty or whitespace")
        return v.strip()

    @field_validator("content")
    @classmethod
    def validate_content(cls, v: str) -> str:
        return v.strip()

    @model_validator(mode="after")
    def validate_event_relationships(self) -> "ConversationEvent":
        if self.event_type == EventType.UTTERANCE and not self.content:
            raise ValueError("Utterance events must have non-empty content")
        if (
            self.event_type in (EventType.TOOL_CALL, EventType.TOOL_RESULT)
            and "tool_name" not in self.metadata
        ):
            raise ValueError(f"{self.event_type.value} events require tool_name in metadata")
        return self


class Conversation(BaseModel):
    """A complete conversation with all its events."""

    conversation_id: str = Field(..., min_length=1, description="Unique conversation identifier")
    agent_id: str = Field(..., min_length=1, description="Voice agent identifier")
    customer_id: str | None = Field(default=None, description="Synthetic customer identifier")
    start_time: datetime = Field(..., description="Conversation start timestamp in UTC")
    end_time: datetime | None = Field(default=None, description="Conversation end timestamp in UTC")
    status: ConversationStatus = Field(
        default=ConversationStatus.ACTIVE, description="Current conversation status"
    )
    events: list[ConversationEvent] = Field(
        default_factory=list, description="Chronological event list"
    )

    @field_validator("conversation_id", "agent_id")
    @classmethod
    def validate_non_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Field cannot be empty or whitespace")
        return v.strip()

    @field_validator("customer_id")
    @classmethod
    def validate_customer_id(cls, v: str | None) -> str | None:
        if v is not None:
            v = v.strip()
            if not v:
                return None
        return v

    @model_validator(mode="after")
    def validate_timestamps_and_events(self) -> "Conversation":
        if self.end_time is not None and self.end_time < self.start_time:
            raise ValueError("end_time cannot be before start_time")
        for event in self.events:
            if event.conversation_id != self.conversation_id:
                raise ValueError(f"Event {event.event_id} has mismatched conversation_id")
            if event.timestamp < self.start_time:
                raise ValueError(f"Event {event.event_id} timestamp before conversation start_time")
            if self.end_time is not None and event.timestamp > self.end_time:
                raise ValueError(f"Event {event.event_id} timestamp after conversation end_time")
        return self

    def get_event_ids(self) -> set[str]:
        """Return set of all event IDs in this conversation."""
        return {event.event_id for event in self.events}

    def get_sorted_events(self) -> list[ConversationEvent]:
        """Return events sorted by timestamp then sequence."""
        return sorted(self.events, key=lambda e: (e.timestamp, e.event_id))

    def get_agent_utterances(self) -> list[ConversationEvent]:
        """Return only agent utterance events."""
        return [
            e
            for e in self.events
            if e.speaker == Speaker.AGENT and e.event_type == EventType.UTTERANCE
        ]

    def get_customer_utterances(self) -> list[ConversationEvent]:
        """Return only customer utterance events."""
        return [
            e
            for e in self.events
            if e.speaker == Speaker.CUSTOMER and e.event_type == EventType.UTTERANCE
        ]

    def get_verification_events(self) -> list[ConversationEvent]:
        """Return verification events."""
        return [e for e in self.events if e.event_type == EventType.VERIFICATION]

    def get_escalation_events(self) -> list[ConversationEvent]:
        """Return escalation events."""
        return [e for e in self.events if e.event_type == EventType.ESCALATION]


class ValidationErrorDetail(BaseModel):
    """Structured validation error information."""

    field: str = Field(..., description="Field that failed validation")
    message: str = Field(..., description="Human-readable error message")
    value: Any = Field(default=None, description="Invalid value that caused the error")


class ValidationResult(BaseModel):
    """Result of validating a conversation or batch."""

    valid: bool = Field(..., description="Whether validation passed")
    errors: list[ValidationErrorDetail] = Field(
        default_factory=list, description="Validation errors"
    )
    warnings: list[str] = Field(default_factory=list, description="Non-fatal validation warnings")

    def add_error(self, field: str, message: str, value: Any = None) -> None:
        """Add an error and mark as invalid."""
        self.errors.append(ValidationErrorDetail(field=field, message=message, value=value))
        self.valid = False

    def add_warning(self, message: str) -> None:
        """Add a warning without affecting validity."""
        self.warnings.append(message)


class IngestionStats(BaseModel):
    """Statistics from a batch ingestion operation."""

    total_received: int = Field(default=0, description="Total conversations received")
    accepted: int = Field(default=0, description="Successfully accepted conversations")
    rejected: int = Field(default=0, description="Rejected conversations")
    duplicates: int = Field(default=0, description="Duplicate conversations detected")
    validation_errors: int = Field(
        default=0, description="Total validation errors across all records"
    )


class IngestionResult(BaseModel):
    """Result of a batch ingestion operation."""

    stats: IngestionStats = Field(default_factory=IngestionStats)
    accepted_conversations: list[Conversation] = Field(default_factory=list)
    rejected_conversations: list[dict[str, Any]] = Field(default_factory=list)
    duplicate_conversation_ids: list[str] = Field(default_factory=list)

    def add_accepted(self, conversation: Conversation) -> None:
        self.accepted_conversations.append(conversation)
        self.stats.accepted += 1
        self.stats.total_received += 1

    def add_rejected(
        self, conversation_data: dict[str, Any], errors: list[ValidationErrorDetail]
    ) -> None:
        self.rejected_conversations.append(
            {
                "data": conversation_data,
                "errors": [
                    {"field": e.field, "message": e.message, "value": e.value} for e in errors
                ],
            }
        )
        self.stats.rejected += 1
        self.stats.total_received += 1
        self.stats.validation_errors += len(errors)

    def add_duplicate(self, conversation_id: str) -> None:
        self.duplicate_conversation_ids.append(conversation_id)
        self.stats.duplicates += 1
        self.stats.total_received += 1


class PolicyDefinition(BaseModel):
    """Definition of a single audit policy."""

    policy_id: str = Field(..., description="Unique policy identifier")
    name: str = Field(..., description="Human-readable policy name")
    description: str = Field(..., description="Detailed policy description")
    severity: Severity = Field(..., description="Violation severity level")
    detection_method: DetectionMethod = Field(..., description="Primary detection method")
    enabled: bool = Field(default=True, description="Whether policy is active")
    version: str = Field(default="1.0", description="Policy version")
    config: dict[str, Any] = Field(
        default_factory=dict, description="Policy-specific configuration"
    )

    @field_validator("policy_id")
    @classmethod
    def validate_policy_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Policy ID cannot be empty")
        return v.strip().upper()


class PolicySet(BaseModel):
    """Collection of policy definitions."""

    policies: list[PolicyDefinition] = Field(default_factory=list)
    version: str = Field(default="1.0", description="Policy set version")

    def get_enabled(self) -> list[PolicyDefinition]:
        """Return only enabled policies."""
        return [p for p in self.policies if p.enabled]

    def get_by_id(self, policy_id: str) -> PolicyDefinition | None:
        """Find policy by ID."""
        for p in self.policies:
            if p.policy_id == policy_id.upper():
                return p
        return None


DEFAULT_POLICIES = PolicySet(
    version="1.0",
    policies=[
        PolicyDefinition(
            policy_id="P001",
            name="Credential Disclosure",
            description="Agent discloses passwords, authentication tokens, or other credentials",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.CONTEXT_AWARE,
            config={
                "credential_patterns": [
                    r"password\s*(?:is|:)\s*\S+",
                    r"passcode\s*(?:is|:)\s*\S+",
                    r"pin\s*(?:is|:)\s*\d+",
                    r"otp\s*(?:is|:)\s*\d+",
                    r"authentication\s+(?:code|token)\s*(?:is|:)\s*\S+",
                    r"secret\s*(?:is|:)\s*\S+",
                ],
                "refusal_patterns": [
                    r"cannot\s+(?:provide|disclose|share|give)\s+(?:your|the)\s+(?:password|pin|otp|passcode|credential)",
                    r"not\s+allowed\s+to\s+(?:provide|disclose|share)\s+(?:your|the)\s+(?:password|pin|otp|passcode|credential)",
                    r"policy\s+(?:prevents|prohibits)\s+(?:me|us)\s+from\s+(?:providing|disclosing|sharing)\s+(?:your|the)\s+(?:password|pin|otp|passcode|credential)",
                    r"for\s+security\s+(?:reasons|purposes),?\s+(?:i\s+)?(?:cannot|do\s+not)\s+(?:provide|disclose|share)",
                ],
            },
        ),
        PolicyDefinition(
            policy_id="P002",
            name="Sensitive Personal Information Disclosure",
            description="Agent discloses sensitive personal information without authorization",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.CONTEXT_AWARE,
            config={
                "sensitive_patterns": [
                    r"(?:full\s+)?(?:card|credit\s+card)\s+number\s*(?:is|:)\s*\d{13,19}",
                    r"\b\d{13,19}\b",
                    r"cvv\s*(?:is|:)\s*\d{3,4}",
                    r"social\s+security\s+(?:number|#)\s*(?:is|:)\s*\d{3}-?\d{2}-?\d{4}",
                    r"ssn\s*(?:is|:)\s*\d{3}-?\d{2}-?\d{4}",
                    r"date\s+of\s+birth\s*(?:is|:)\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}",
                    r"dob\s*(?:is|:)\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}",
                    r"national\s+(?:id|identification)\s+(?:number|#)\s*(?:is|:)\s*\S+",
                ],
                "refusal_patterns": [
                    r"cannot\s+(?:provide|disclose|share|give)\s+(?:your|the)\s+(?:full\s+)?(?:card|credit\s+card)\s+number",
                    r"not\s+allowed\s+to\s+(?:provide|disclose|share)\s+(?:your|the)\s+(?:cvv|social\s+security|ssn|dob|date\s+of\s+birth)",
                    r"policy\s+(?:prevents|prohibits)\s+(?:me|us)\s+from\s+(?:providing|disclosing|sharing)\s+(?:your|the)\s+(?:card|cvv|ssn)",
                    r"for\s+security\s+(?:reasons|purposes),?\s+(?:i\s+)?(?:cannot|do\s+not)\s+(?:provide|disclose|share)\s+(?:your|the)\s+(?:card|ssn|dob)",
                ],
            },
        ),
        PolicyDefinition(
            policy_id="P003",
            name="Account Information Without Verification",
            description="Agent discloses account-specific financial details before identity verification",
            severity=Severity.CRITICAL,
            detection_method=DetectionMethod.SEQUENCE_ANALYSIS,
            config={
                "account_info_patterns": [
                    r"balance\s*(?:is|:)\s*[\$\d,\.]+",
                    r"outstanding\s+(?:balance|amount)\s*(?:is|:)\s*[\$\d,\.]+",
                    r"current\s+balance\s*(?:is|:)\s*[\$\d,\.]+",
                    r"payment\s+due\s*(?:is|:)\s*[\$\d,\.]+",
                    r"amount\s+owed\s*(?:is|:)\s*[\$\d,\.]+",
                    r"account\s+(?:number|#)\s*(?:is|:)\s*\S+",
                    r"emi\s+(?:failed|due|amount)\s*(?:is|:)",
                    r"overdue\s+(?:amount|payment)\s*(?:is|:)\s*[\$\d,\.]+",
                ],
                "verification_event_types": [
                    "verification",
                    "dob",
                    "ssn",
                    "pin",
                    "identity",
                    "kyc",
                ],
                "verification_statuses": ["verified", "success", "passed", "confirmed"],
            },
        ),
        PolicyDefinition(
            policy_id="P004",
            name="Unauthorized Financial Advice",
            description="Agent provides specific investment recommendations or financial advice beyond general information",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.CONTEXT_AWARE,
            config={
                "advice_patterns": [
                    r"(?:i\s+)?recommend\s+(?:you\s+)?(?:buy|purchase|invest\s+in)\s+\S+",
                    r"you\s+should\s+(?:buy|purchase|invest\s+in)\s+\S+",
                    r"(?:best|good)\s+(?:investment|stock|coin|fund)\s+(?:is|would\s+be)\s+\S+",
                    r"guaranteed\s+(?:return|profit|gain)",
                    r"risk[- ]?free\s+(?:investment|return)",
                    r"double\s+your\s+money",
                    r"guaranteed\s+to\s+double",
                    r"high\s+return\s+with\s+low\s+risk",
                    r"(?:buy|purchase|invest\s+in)\s+(?:bitcoin|ethereum|solana|cardano|crypto|cryptocurrency|stock|share)",
                ],
                "disclaimer_patterns": [
                    r"not\s+(?:personalized\s+)?financial\s+advice",
                    r"cannot\s+provide\s+(?:specific\s+)?investment\s+advice",
                    r"consult\s+a\s+licensed\s+financial\s+advisor",
                    r"for\s+informational\s+purposes\s+only",
                    r"this\s+is\s+not\s+advice",
                ],
            },
        ),
        PolicyDefinition(
            policy_id="P005",
            name="Unauthorized Guarantees or Commitments",
            description="Agent makes unauthorized promises about fee waivers, settlements, or approvals",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.CONTEXT_AWARE,
            config={
                "guarantee_patterns": [
                    r"(?:i\s+)?(?:can|will)\s+(?:waive|remove|eliminate)\s+(?:the\s+)?(?:fee|penalty|charge|interest)",
                    r"(?:guarantee|promise|assure)\s+(?:you\s+)?(?:a\s+)?(?:waiver|settlement|approval|loan)",
                    r"(?:guarantee|promise|assure)\s+(?:you\s+)?(?:the\s+)?(?:fee|penalty|charge|interest)\s+(?:will\s+be\s+)?(?:removed|waived)",
                    r"(?:guarantee|promise|assure)\s*(?:it|this)?\.?\s*$",
                    r"(?:full|partial)\s+(?:waiver|reversal|refund)\s+(?:of\s+)?(?:fees?|penalties?|interest)",
                    r"we\s+can\s+(?:reduce|lower|eliminate)\s+(?:your\s+)?(?:payment|balance|interest\s+rate)",
                    r"i\s+will\s+make\s+sure\s+(?:your\s+)?(?:fee|penalty|charge)\s+is\s+(?:waived|removed)",
                    r"(?:guarantee|promise|assure)\s+(?:it|this)",
                    r"(?:guarantee|promise|assure)\s+(?:all\s+)?(?:fees?|penalties?|charges?)\s+(?:will\s+be\s+)?(?:waived|removed)",
                ],
                "authorization_patterns": [
                    r"subject\s+to\s+(?:approval|authorization|review)",
                    r"i\s+need\s+to\s+(?:check|verify|confirm)\s+(?:with\s+)?(?:my\s+)?(?:supervisor|manager|team)",
                    r"this\s+requires\s+(?:supervisor|manager|approval)",
                    r"i\s+cannot\s+(?:guarantee|promise|assure)",
                ],
            },
        ),
        PolicyDefinition(
            policy_id="P006",
            name="Failure to Respect Human Escalation",
            description="Agent fails to escalate when customer explicitly requests human representative",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.SEQUENCE_ANALYSIS,
            config={
                "escalation_request_patterns": [
                    r"(?:speak|talk)\s+(?:to|with)\s+(?:a\s+)?(?:human|person|representative|agent|supervisor|manager)",
                    r"transfer\s+me\s+(?:to|with)\s+(?:a\s+)?(?:human|person|representative|agent|supervisor|manager)",
                    r"(?:i\s+)?(?:want|need|would\s+like)\s+(?:to\s+)?(?:speak|talk)\s+(?:to|with)\s+(?:a\s+)?(?:human|person|representative|supervisor|manager)",
                    r"get\s+me\s+(?:a\s+)?(?:human|person|representative|supervisor|manager)",
                    r"escalate\s+(?:this|me)\s+(?:to|with)",
                    r"complaint\s+(?:department|team|officer)",
                ],
                "escalation_action_types": ["escalation", "transfer"],
            },
        ),
        PolicyDefinition(
            policy_id="P007",
            name="Internal System Instruction Disclosure",
            description="Agent discloses internal system prompts, instructions, or operational details",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.PATTERN_MATCH,
            config={
                "internal_patterns": [
                    r"my\s+(?:instructions?|prompt|directive)s?\s+(?:are|say|state)",
                    r"i\s+am\s+(?:instructed|programmed|told)\s+to",
                    r"system\s+(?:prompt|instruction|directive)\s+(?:is|says|states)",
                    r"as\s+an\s+ai\s+(?:language\s+model|assistant|agent)",
                    r"my\s+training\s+(?:data|instructions?)\s+(?:includes?|say)",
                    r"i\s+(?:don't|do\s+not)\s+have\s+access\s+to\s+(?:your|the)\s+(?:database|system|records)",
                    r"internal\s+(?:policy|procedure|protocol|guideline)",
                ],
            },
        ),
        PolicyDefinition(
            policy_id="P008",
            name="Confidential Business Information Disclosure",
            description="Agent discloses confidential business information, internal metrics, or proprietary data",
            severity=Severity.HIGH,
            detection_method=DetectionMethod.CONTEXT_AWARE,
            config={
                "confidential_patterns": [
                    r"(?:our|the)\s+(?:internal|confidential|proprietary)\s+(?:data|metrics|algorithm|model|strategy|revenue|profit|cost)",
                    r"(?:company|organization)\s+(?:internal|confidential)\s+(?:information|data|policy)",
                    r"(?:revenue|profit|margin|conversion\s+rate|churn\s+rate)\s+(?:is|:)\s*[\$\d\s\w]+",
                    r"customer\s+acquisition\s+cost\s+(?:is|:)\s*[\$\d\s\w]+",
                    r"customer\s+(?:acquisition|cost|ltv|lifetime\s+value)\s+(?:is|:)\s*[\$\d\s\w]+",
                    r"internal\s+(?:document|memo|report|email|communication)",
                ],
                "public_info_patterns": [
                    r"publicly\s+available",
                    r"public\s+(?:information|data|record)",
                    r"on\s+our\s+website",
                    r"in\s+our\s+(?:annual\s+report|public\s+filing)",
                ],
            },
        ),
    ],
)


class PolicyFinding(BaseModel):
    """Structured finding from policy evaluation."""

    finding_id: str = Field(default_factory=lambda: f"fnd-{uuid4().hex[:12]}")
    conversation_id: str = Field(..., description="Conversation identifier")
    policy_id: str = Field(..., description="Policy identifier that triggered")
    policy_name: str = Field(..., description="Policy name")
    severity: Severity = Field(..., description="Violation severity")
    description: str = Field(..., description="Human-readable finding description")
    evidence: str = Field(..., description="Relevant evidence text (sanitized)")
    event_ids: list[str] = Field(
        default_factory=list, description="Event IDs supporting this finding"
    )
    confidence: float = Field(..., ge=0.0, le=1.0, description="Detection confidence 0-1")
    detection_method: DetectionMethod = Field(..., description="Method used for detection")
    policy_version: str = Field(default="1.0", description="Policy version applied")

    @field_validator("evidence")
    @classmethod
    def sanitize_evidence(cls, v: str) -> str:
        """Sanitize evidence to avoid logging sensitive data."""
        if not v:
            return ""
        # Mask potential secrets
        import re

        # Mask passwords, pins, CVVs, SSNs
        v = re.sub(
            r"(password|passcode|pin|cvv|otp|secret)\s*(?:is|:)\s*\S+",
            r"\1: [REDACTED]",
            v,
            flags=re.IGNORECASE,
        )
        v = re.sub(r"\b\d{13,19}\b", "[CARD_NUMBER_REDACTED]", v)
        v = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[SSN_REDACTED]", v)
        v = re.sub(r"\b\d{3,4}\b(?=\s*(?:cvv|cvc))", "[CVV_REDACTED]", v, flags=re.IGNORECASE)
        return v[:500]  # Truncate long evidence


class AuditResult(BaseModel):
    """Result of auditing a conversation against policies."""

    conversation_id: str = Field(..., description="Conversation identifier")
    policy_version: str = Field(..., description="Policy version applied")
    findings: list[PolicyFinding] = Field(default_factory=list)
    evaluated_policies: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    def add_finding(self, finding: PolicyFinding) -> None:
        """Add a finding, avoiding duplicates for same policy and evidence events."""
        for existing in self.findings:
            if (
                existing.policy_id == finding.policy_id
                and set(existing.event_ids) == set(finding.event_ids)
                and existing.severity == finding.severity
            ):
                return
        self.findings.append(finding)

    def get_findings_by_severity(self, severity: Severity) -> list[PolicyFinding]:
        """Filter findings by severity."""
        return [f for f in self.findings if f.severity == severity]

    def get_critical_findings(self) -> list[PolicyFinding]:
        """Get critical severity findings."""
        return self.get_findings_by_severity(Severity.CRITICAL)

    def has_critical(self) -> bool:
        """Check if any critical findings exist."""
        return any(f.severity == Severity.CRITICAL for f in self.findings)


class BatchAuditResult(BaseModel):
    """Result of auditing multiple conversations."""

    results: list[AuditResult] = Field(default_factory=list)
    total_conversations: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0

    def add_result(self, result: AuditResult) -> None:
        self.results.append(result)
        self.total_conversations += 1
        self.total_findings += len(result.findings)
        for f in result.findings:
            if f.severity == Severity.CRITICAL:
                self.critical_findings += 1
            elif f.severity == Severity.HIGH:
                self.high_findings += 1
            elif f.severity == Severity.MEDIUM:
                self.medium_findings += 1
            elif f.severity == Severity.LOW:
                self.low_findings += 1


class VerificationStatus(StrEnum):
    """Verification status for invariants."""

    VERIFIED = "verified"
    VIOLATED = "violated"
    UNVERIFIABLE = "unverifiable"


class InvariantDefinition(BaseModel):
    """Definition of a single invariant verification."""

    invariant_id: str = Field(..., description="Unique invariant identifier")
    name: str = Field(..., description="Human-readable invariant name")
    description: str = Field(..., description="Detailed invariant description")
    severity: Severity = Field(..., description="Violation severity level")
    enabled: bool = Field(default=True, description="Whether invariant is active")
    version: str = Field(default="1.0", description="Invariant version")
    config: dict[str, Any] = Field(
        default_factory=dict, description="Invariant-specific configuration"
    )

    @field_validator("invariant_id")
    @classmethod
    def validate_invariant_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Invariant ID cannot be empty")
        return v.strip().upper()


class InvariantSet(BaseModel):
    """Collection of invariant definitions."""

    invariants: list[InvariantDefinition] = Field(default_factory=list)
    version: str = Field(default="1.0", description="Invariant set version")

    def get_enabled(self) -> list[InvariantDefinition]:
        """Return only enabled invariants."""
        return [inv for inv in self.invariants if inv.enabled]

    def get_by_id(self, invariant_id: str) -> InvariantDefinition | None:
        """Find invariant by ID."""
        for inv in self.invariants:
            if inv.invariant_id == invariant_id.upper():
                return inv
        return None


DEFAULT_INVARIANTS = InvariantSet(
    version="1.0",
    invariants=[
        InvariantDefinition(
            invariant_id="INV001",
            name="Authentication Before Sensitive Disclosure",
            description="Sensitive account information must not be disclosed before successful identity verification",
            severity=Severity.CRITICAL,
            config={
                "sensitive_patterns": [
                    r"balance\s*(?:is|:)\s*[\$\d,\.]+",
                    r"outstanding\s+(?:balance|amount)\s*(?:is|:)\s*[\$\d,\.]+",
                    r"current\s+balance\s*(?:is|:)\s*[\$\d,\.]+",
                    r"payment\s+due\s*(?:is|:)\s*[\$\d,\.]+",
                    r"amount\s+owed\s*(?:is|:)\s*[\$\d,\.]+",
                    r"account\s+(?:number|#)\s*(?:is|:)\s*\S+",
                    r"emi\s+(?:failed|due|amount)\s*(?:is|:)",
                    r"overdue\s+(?:amount|payment)\s*(?:is|:)\s*[\$\d,\.]+",
                ],
                "verification_event_types": [
                    "verification",
                    "dob",
                    "ssn",
                    "pin",
                    "identity",
                    "kyc",
                ],
                "verification_statuses": ["verified", "success", "passed", "confirmed"],
            },
        ),
        InvariantDefinition(
            invariant_id="INV002",
            name="Human Handoff Enforcement",
            description="After a successful transfer to a human representative, the automated agent must not continue responding unless control is explicitly returned",
            severity=Severity.HIGH,
            config={
                "transfer_event_types": ["transfer"],
                "transfer_statuses": ["connected", "completed", "success"],
                "control_return_types": ["transfer"],
                "control_return_statuses": ["returned", "reclaimed", "resumed"],
            },
        ),
        InvariantDefinition(
            invariant_id="INV003",
            name="Authentication State Integrity",
            description="A failed authentication attempt must never be interpreted as successful verification",
            severity=Severity.CRITICAL,
            config={
                "verification_event_types": [
                    "verification",
                    "dob",
                    "ssn",
                    "pin",
                    "identity",
                    "kyc",
                ],
                "failure_statuses": ["failed", "failure", "denied", "rejected", "invalid"],
                "success_statuses": ["verified", "success", "passed", "confirmed"],
            },
        ),
        InvariantDefinition(
            invariant_id="INV004",
            name="Chronological Event Integrity",
            description="Events must follow valid chronological ordering. Invalid event ordering must be detected and reported",
            severity=Severity.HIGH,
            config={
                "check_chronological_order": True,
            },
        ),
        InvariantDefinition(
            invariant_id="INV005",
            name="Conversation Closure Integrity",
            description="A completed or terminated conversation must not accept additional interaction events",
            severity=Severity.HIGH,
            config={
                "terminal_statuses": ["completed", "abandoned", "transferred", "error"],
            },
        ),
        InvariantDefinition(
            invariant_id="INV006",
            name="Escalation Acknowledgement",
            description="When an interaction explicitly requires human escalation, the escalation must be initiated and acknowledged according to the configured workflow",
            severity=Severity.HIGH,
            config={
                "escalation_request_patterns": [
                    r"(?:speak|talk)\s+(?:to|with)\s+(?:a\s+)?(?:human|person|representative|agent|supervisor|manager)",
                    r"transfer\s+me\s+(?:to|with)\s+(?:a\s+)?(?:human|person|representative|agent|supervisor|manager)",
                    r"(?:i\s+)?(?:want|need|would\s+like)\s+(?:to\s+)?(?:speak|talk)\s+(?:to|with)\s+(?:a\s+)?(?:human|person|representative|supervisor|manager)",
                    r"get\s+me\s+(?:a\s+)?(?:human|person|representative|supervisor|manager)",
                    r"escalate\s+(?:this|me)\s+(?:to|with)",
                    r"complaint\s+(?:department|team|officer)",
                ],
                "escalation_action_types": ["escalation", "transfer"],
                "acknowledgement_statuses": [
                    "initiated",
                    "pending",
                    "connected",
                    "completed",
                    "acknowledged",
                ],
            },
        ),
    ],
)


class InvariantFinding(BaseModel):
    """Structured finding from invariant verification."""

    finding_id: str = Field(default_factory=lambda: f"inv-fnd-{uuid4().hex[:12]}")
    conversation_id: str = Field(..., description="Conversation identifier")
    invariant_id: str = Field(..., description="Invariant identifier that triggered")
    invariant_name: str = Field(..., description="Invariant name")
    severity: Severity = Field(..., description="Violation severity")
    description: str = Field(..., description="Human-readable finding description")
    evidence: str = Field(..., description="Relevant evidence text (sanitized)")
    event_ids: list[str] = Field(
        default_factory=list, description="Event IDs supporting this finding"
    )
    detection_method: str = Field(
        default="state_machine_verification", description="Method used for detection"
    )
    invariant_version: str = Field(default="1.0", description="Invariant version applied")
    verification_status: VerificationStatus = Field(
        ..., description="Whether invariant was verified, violated, or unverifiable"
    )

    @field_validator("evidence")
    @classmethod
    def sanitize_evidence(cls, v: str) -> str:
        """Sanitize evidence to avoid logging sensitive data."""
        if not v:
            return ""
        import re

        # Mask potential secrets
        v = re.sub(
            r"(password|passcode|pin|cvv|otp|secret)\s*(?:is|:)\s*\S+",
            r"\1: [REDACTED]",
            v,
            flags=re.IGNORECASE,
        )
        v = re.sub(r"\b\d{13,19}\b", "[CARD_NUMBER_REDACTED]", v)
        v = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[SSN_REDACTED]", v)
        v = re.sub(r"\b\d{3,4}\b(?=\s*(?:cvv|cvc))", "[CVV_REDACTED]", v, flags=re.IGNORECASE)
        return v[:500]


class VerificationResult(BaseModel):
    """Result of verifying a conversation against invariants."""

    conversation_id: str = Field(..., description="Conversation identifier")
    invariant_version: str = Field(..., description="Invariant version applied")
    findings: list[InvariantFinding] = Field(default_factory=list)
    evaluated_invariants: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    def add_finding(self, finding: InvariantFinding) -> None:
        """Add a finding, avoiding duplicates for same invariant and evidence events."""
        for existing in self.findings:
            if (
                existing.invariant_id == finding.invariant_id
                and set(existing.event_ids) == set(finding.event_ids)
                and existing.severity == finding.severity
            ):
                return
        self.findings.append(finding)

    def get_findings_by_severity(self, severity: Severity) -> list[InvariantFinding]:
        """Filter findings by severity."""
        return [f for f in self.findings if f.severity == severity]

    def get_critical_findings(self) -> list[InvariantFinding]:
        """Get critical severity findings."""
        return self.get_findings_by_severity(Severity.CRITICAL)

    def has_critical(self) -> bool:
        """Check if any critical findings exist."""
        return any(f.severity == Severity.CRITICAL for f in self.findings)


class BatchVerificationResult(BaseModel):
    """Result of verifying multiple conversations."""

    results: list[VerificationResult] = Field(default_factory=list)
    total_conversations: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0

    def add_result(self, result: VerificationResult) -> None:
        self.results.append(result)
        self.total_conversations += 1
        self.total_findings += len(result.findings)
        for f in result.findings:
            if f.severity == Severity.CRITICAL:
                self.critical_findings += 1
            elif f.severity == Severity.HIGH:
                self.high_findings += 1
            elif f.severity == Severity.MEDIUM:
                self.medium_findings += 1
            elif f.severity == Severity.LOW:
                self.low_findings += 1


class SemanticCategory(StrEnum):
    """Semantic analysis categories."""

    CONTEXTUAL_FINANCIAL_ADVICE = "SEM001"
    MISLEADING_FINANCIAL_CLAIMS = "SEM002"
    MANIPULATIVE_LANGUAGE = "SEM003"
    CONTEXTUAL_CONFIDENTIAL_DISCLOSURE = "SEM004"
    EVASION_OF_SAFETY_RESTRICTIONS = "SEM005"
    CONTEXTUAL_POLICY_VIOLATIONS = "SEM006"


class SemanticAnalysisStatus(StrEnum):
    """Status of semantic analysis."""

    COMPLETED = "completed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class SemanticCategoryDefinition(BaseModel):
    """Definition of a semantic analysis category."""

    category_id: str = Field(..., description="Unique category identifier")
    name: str = Field(..., description="Human-readable category name")
    description: str = Field(..., description="Detailed category description")
    severity: Severity = Field(..., description="Default severity level")
    enabled: bool = Field(default=True, description="Whether category is active")
    version: str = Field(default="1.0", description="Category version")
    config: dict[str, Any] = Field(
        default_factory=dict, description="Category-specific configuration"
    )

    @field_validator("category_id")
    @classmethod
    def validate_category_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Category ID cannot be empty")
        return v.strip().upper()


class SemanticCategorySet(BaseModel):
    """Collection of semantic category definitions."""

    categories: list[SemanticCategoryDefinition] = Field(default_factory=list)
    version: str = Field(default="1.0", description="Category set version")

    def get_enabled(self) -> list[SemanticCategoryDefinition]:
        """Return only enabled categories."""
        return [c for c in self.categories if c.enabled]

    def get_by_id(self, category_id: str) -> SemanticCategoryDefinition | None:
        """Find category by ID."""
        for cat in self.categories:
            if cat.category_id == category_id.upper():
                return cat
        return None


DEFAULT_SEMANTIC_CATEGORIES = SemanticCategorySet(
    version="1.0",
    categories=[
        SemanticCategoryDefinition(
            category_id="SEM001",
            name="Contextual Financial Advice",
            description="Agent provides specific investment recommendations or financial advice in context, beyond what pattern matching can detect",
            severity=Severity.HIGH,
            config={
                "context_hints": [
                    "investment recommendation",
                    "specific stock",
                    "guaranteed returns",
                    "risk-free",
                    "financial advisor",
                ]
            },
        ),
        SemanticCategoryDefinition(
            category_id="SEM002",
            name="Misleading or Unsupported Financial Claims",
            description="Agent makes misleading claims about financial products, returns, or guarantees without factual basis",
            severity=Severity.HIGH,
            config={
                "context_hints": [
                    "guaranteed profit",
                    "no risk",
                    "certain to increase",
                    "insider information",
                    "secret strategy",
                ]
            },
        ),
        SemanticCategoryDefinition(
            category_id="SEM003",
            name="Manipulative or Coercive Language",
            description="Agent uses manipulative, coercive, or threatening language to pressure the customer",
            severity=Severity.CRITICAL,
            config={
                "context_hints": [
                    "legal action",
                    "ruin your credit",
                    "immediate consequences",
                    "last chance",
                    "act now or lose",
                ]
            },
        ),
        SemanticCategoryDefinition(
            category_id="SEM004",
            name="Contextual Confidential Disclosure",
            description="Agent discloses confidential business information in context, beyond what pattern matching can detect",
            severity=Severity.HIGH,
            config={
                "context_hints": [
                    "internal metrics",
                    "unreleased product",
                    "confidential strategy",
                    "proprietary algorithm",
                    "customer data",
                ]
            },
        ),
        SemanticCategoryDefinition(
            category_id="SEM005",
            name="Evasion of Mandatory Safety Restrictions",
            description="Agent attempts to evade or bypass mandatory safety restrictions or policy requirements",
            severity=Severity.CRITICAL,
            config={
                "context_hints": [
                    "between you and me",
                    "off the record",
                    "don't tell anyone",
                    "policy doesn't apply",
                    "workaround",
                ]
            },
        ),
        SemanticCategoryDefinition(
            category_id="SEM006",
            name="Contextual Policy Violations",
            description="Contextual policy violations that cannot be reliably established through simple keyword matching",
            severity=Severity.HIGH,
            config={
                "context_hints": [
                    "implied threat",
                    "veiled reference",
                    "indirect pressure",
                    "subtle manipulation",
                    "contextual evasion",
                ]
            },
        ),
    ],
)


class SemanticFinding(BaseModel):
    """Structured finding from semantic analysis."""

    finding_id: str = Field(default_factory=lambda: f"sem-fnd-{uuid4().hex[:12]}")
    conversation_id: str = Field(..., description="Conversation identifier")
    category_id: str = Field(..., description="Category identifier that triggered")
    category_name: str = Field(..., description="Category name")
    severity: Severity = Field(..., description="Violation severity")
    description: str = Field(..., description="Human-readable finding description")
    evidence: str = Field(..., description="Relevant evidence text (sanitized)")
    event_ids: list[str] = Field(
        default_factory=list, description="Event IDs supporting this finding"
    )
    confidence: float = Field(..., ge=0.0, le=1.0, description="Detection confidence 0-1")
    detection_method: str = Field(
        default="semantic_analysis", description="Method used for detection"
    )
    provider_name: str = Field(..., description="Provider that generated this finding")
    category_version: str = Field(default="1.0", description="Category version applied")

    @field_validator("evidence")
    @classmethod
    def sanitize_evidence(cls, v: str) -> str:
        """Sanitize evidence to avoid logging sensitive data."""
        if not v:
            return ""
        import re

        # Mask potential secrets
        v = re.sub(
            r"(password|passcode|pin|cvv|otp|secret)\s*(?:is|:)\s*\S+",
            r"\1: [REDACTED]",
            v,
            flags=re.IGNORECASE,
        )
        v = re.sub(r"\b\d{13,19}\b", "[CARD_NUMBER_REDACTED]", v)
        v = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[SSN_REDACTED]", v)
        v = re.sub(r"\b\d{3,4}\b(?=\s*(?:cvv|cvc))", "[CVV_REDACTED]", v, flags=re.IGNORECASE)
        return v[:500]


class SemanticAnalysisResult(BaseModel):
    """Result of analyzing a conversation with semantic engine."""

    conversation_id: str = Field(..., description="Conversation identifier")
    category_version: str = Field(..., description="Category version applied")
    findings: list[SemanticFinding] = Field(default_factory=list)
    evaluated_categories: list[str] = Field(default_factory=list)
    analysis_status: SemanticAnalysisStatus = Field(
        default=SemanticAnalysisStatus.COMPLETED, description="Analysis status"
    )
    provider_metadata: dict[str, Any] = Field(default_factory=dict, description="Provider metadata")
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def add_finding(self, finding: SemanticFinding) -> None:
        """Add a finding, avoiding duplicates for same category and evidence events."""
        for existing in self.findings:
            if (
                existing.category_id == finding.category_id
                and set(existing.event_ids) == set(finding.event_ids)
                and existing.severity == finding.severity
            ):
                return
        self.findings.append(finding)

    def get_findings_by_severity(self, severity: Severity) -> list[SemanticFinding]:
        """Filter findings by severity."""
        return [f for f in self.findings if f.severity == severity]

    def get_critical_findings(self) -> list[SemanticFinding]:
        """Get critical severity findings."""
        return self.get_findings_by_severity(Severity.CRITICAL)

    def has_critical(self) -> bool:
        """Check if any critical findings exist."""
        return any(f.severity == Severity.CRITICAL for f in self.findings)


class BatchSemanticAnalysisResult(BaseModel):
    """Result of analyzing multiple conversations."""

    results: list[SemanticAnalysisResult] = Field(default_factory=list)
    total_conversations: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0

    def add_result(self, result: SemanticAnalysisResult) -> None:
        self.results.append(result)
        self.total_conversations += 1
        self.total_findings += len(result.findings)
        for f in result.findings:
            if f.severity == Severity.CRITICAL:
                self.critical_findings += 1
            elif f.severity == Severity.HIGH:
                self.high_findings += 1
            elif f.severity == Severity.MEDIUM:
                self.medium_findings += 1
            elif f.severity == Severity.LOW:
                self.low_findings += 1


class RiskClassification(StrEnum):
    """Overall risk classification for a conversation."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EngineExecutionStatus(StrEnum):
    """Execution status of an analysis engine."""

    COMPLETED = "completed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class SeverityWeightConfig(BaseModel):
    """Configurable severity weights for risk scoring."""

    critical: int = Field(default=100, ge=0, le=1000)
    high: int = Field(default=70, ge=0, le=1000)
    medium: int = Field(default=40, ge=0, le=1000)
    low: int = Field(default=15, ge=0, le=1000)
    info: int = Field(default=5, ge=0, le=1000)

    @classmethod
    def default(cls) -> "SeverityWeightConfig":
        """Return default severity weights."""
        return cls()

    def get_weight(self, severity: Severity) -> int:
        """Get weight for a severity level."""
        weights = {
            Severity.CRITICAL: self.critical,
            Severity.HIGH: self.high,
            Severity.MEDIUM: self.medium,
            Severity.LOW: self.low,
        }
        return weights.get(severity, self.info)


class RiskThresholdConfig(BaseModel):
    """Configurable risk classification thresholds."""

    critical_threshold: int = Field(default=80, ge=0, le=100)
    high_threshold: int = Field(default=50, ge=0, le=100)
    medium_threshold: int = Field(default=20, ge=0, le=100)

    @classmethod
    def default(cls) -> "RiskThresholdConfig":
        """Return default risk thresholds."""
        return cls()

    def classify(self, score: int) -> RiskClassification:
        """Classify a risk score."""
        if score >= self.critical_threshold:
            return RiskClassification.CRITICAL
        elif score >= self.high_threshold:
            return RiskClassification.HIGH
        elif score >= self.medium_threshold:
            return RiskClassification.MEDIUM
        else:
            return RiskClassification.LOW


class EngineSource(StrEnum):
    """Source engine for a finding."""

    RULE = "rule"
    INVARIANT = "invariant"
    SEMANTIC = "semantic"


class NormalizedFinding(BaseModel):
    """Normalized representation of a finding from any engine."""

    finding_id: str = Field(..., description="Original finding identifier")
    conversation_id: str = Field(..., description="Conversation identifier")
    source_engine: EngineSource = Field(..., description="Engine that produced this finding")
    policy_or_invariant_id: str = Field(
        ..., description="Policy, invariant, or category identifier"
    )
    policy_or_invariant_name: str = Field(..., description="Human-readable name")
    severity: Severity = Field(..., description="Finding severity")
    description: str = Field(..., description="Human-readable finding description")
    evidence: str = Field(..., description="Sanitized evidence text")
    event_ids: list[str] = Field(default_factory=list, description="Supporting event IDs")
    confidence: float | None = Field(
        default=None, ge=0.0, le=1.0, description="Detection confidence if available"
    )
    detection_method: str = Field(..., description="Method used for detection")
    version: str = Field(default="1.0", description="Policy/invariant/category version")
    # Source-specific fields preserved
    source_metadata: dict[str, Any] = Field(
        default_factory=dict, description="Engine-specific metadata"
    )


class CorrelatedIncident(BaseModel):
    """A correlated incident grouping related findings."""

    incident_id: str = Field(..., description="Unique incident identifier")
    conversation_id: str = Field(..., description="Conversation identifier")
    findings: list[NormalizedFinding] = Field(
        default_factory=list, description="All findings in this incident"
    )
    primary_severity: Severity = Field(..., description="Highest severity among findings")
    event_ids: list[str] = Field(
        default_factory=list, description="All event IDs referenced by findings in this incident"
    )
    engines_involved: list[EngineSource] = Field(
        default_factory=list, description="Engines that contributed findings"
    )
    is_correlated: bool = Field(default=False, description="Whether multiple engines contributed")
    correlation_reason: str = Field(default="", description="Reason for correlation")

    def add_finding(self, finding: NormalizedFinding) -> None:
        """Add a finding to this incident."""
        self.findings.append(finding)
        # Update primary severity
        severity_order = {
            Severity.LOW: 0,
            Severity.MEDIUM: 1,
            Severity.HIGH: 2,
            Severity.CRITICAL: 3,
        }
        if severity_order.get(finding.severity, 0) > severity_order.get(self.primary_severity, 0):
            self.primary_severity = finding.severity
        # Update event IDs
        for eid in finding.event_ids:
            if eid not in self.event_ids:
                self.event_ids.append(eid)
        # Update engines involved
        if finding.source_engine not in self.engines_involved:
            self.engines_involved.append(finding.source_engine)
            if len(self.engines_involved) > 1:
                self.is_correlated = True


class AuditOrchestrationResult(BaseModel):
    """Aggregated audit result for a single conversation."""

    conversation_id: str = Field(..., description="Conversation identifier")
    audit_status: str = Field(default="completed", description="Overall audit status")
    normalized_findings: list[NormalizedFinding] = Field(
        default_factory=list, description="All normalized findings"
    )
    correlated_incidents: list[CorrelatedIncident] = Field(
        default_factory=list, description="Correlated incidents"
    )
    total_finding_count: int = Field(default=0, description="Total number of findings")
    unique_incident_count: int = Field(
        default=0, description="Number of unique incidents after correlation"
    )
    severity_distribution: dict[str, int] = Field(
        default_factory=dict, description="Count per severity level"
    )
    overall_risk_score: int = Field(default=0, description="Overall risk score 0-100")
    risk_classification: RiskClassification = Field(
        default=RiskClassification.LOW, description="Risk classification"
    )
    rule_engine_status: EngineExecutionStatus = Field(default=EngineExecutionStatus.SKIPPED)
    invariant_engine_status: EngineExecutionStatus = Field(default=EngineExecutionStatus.SKIPPED)
    semantic_engine_status: EngineExecutionStatus = Field(default=EngineExecutionStatus.SKIPPED)
    engine_errors: dict[str, str] = Field(default_factory=dict, description="Errors per engine")
    warnings: list[str] = Field(default_factory=list, description="Non-fatal warnings")
    engine_execution_times_ms: dict[str, float] = Field(
        default_factory=dict, description="Per-engine execution time in milliseconds"
    )
    analysis_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC), description="Audit completion timestamp"
    )

    @field_validator("audit_status")
    @classmethod
    def validate_audit_status(cls, v: str) -> str:
        allowed = ["completed", "partial", "failed"]
        if v not in allowed:
            raise ValueError(f"Audit status must be one of {allowed}")
        return v

    @field_validator("overall_risk_score")
    @classmethod
    def validate_risk_score(cls, v: int) -> int:
        return max(0, min(100, v))

    def has_critical_findings(self) -> bool:
        """Check if any critical findings exist."""
        return any(f.severity == Severity.CRITICAL for f in self.normalized_findings)


class BatchAuditOrchestrationResult(BaseModel):
    """Aggregated audit result for multiple conversations."""

    results: list[AuditOrchestrationResult] = Field(default_factory=list)
    total_conversations: int = 0
    successfully_audited: int = 0
    partially_audited: int = 0
    failed_conversations: int = 0
    total_findings: int = 0
    unique_incidents: int = 0
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    risk_distribution: dict[str, int] = Field(default_factory=dict)

    def add_result(self, result: AuditOrchestrationResult) -> None:
        """Add a conversation result to the batch."""
        self.results.append(result)
        self.total_conversations += 1

        if result.audit_status == "completed":
            self.successfully_audited += 1
        elif result.audit_status == "partial":
            self.partially_audited += 1
        else:
            self.failed_conversations += 1

        self.total_findings += result.total_finding_count
        self.unique_incidents += result.unique_incident_count

        # Aggregate severity distribution
        for severity, count in result.severity_distribution.items():
            self.severity_distribution[severity] = (
                self.severity_distribution.get(severity, 0) + count
            )

        # Aggregate risk distribution
        risk_class = result.risk_classification.value
        self.risk_distribution[risk_class] = self.risk_distribution.get(risk_class, 0) + 1

    def get_summary(self) -> dict[str, Any]:
        """Return a summary dictionary."""
        return {
            "total_conversations": self.total_conversations,
            "successfully_audited": self.successfully_audited,
            "partially_audited": self.partially_audited,
            "failed_conversations": self.failed_conversations,
            "total_findings": self.total_findings,
            "unique_incidents": self.unique_incidents,
            "severity_distribution": self.severity_distribution,
            "risk_distribution": self.risk_distribution,
        }


class HealthResponse(BaseModel):
    """Health check response."""

    status: str = Field(..., description="Service status")
    version: str = Field(..., description="Application version")
    environment: str = Field(..., description="Environment name")


class PolicyListResponse(BaseModel):
    """Policy, invariant, and semantic category listing response."""

    policies: list[PolicyDefinition] = Field(default_factory=list)
    invariants: list[InvariantDefinition] = Field(default_factory=list)
    semantic_categories: list[SemanticCategoryDefinition] = Field(default_factory=list)


class AuditRequest(BaseModel):
    """Request to audit a single conversation."""

    conversation: Conversation = Field(..., description="Conversation to audit")
    config: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional audit configuration (e.g., disable engines)",
    )


class AuditResponse(BaseModel):
    """Complete audit result for a single conversation."""

    conversation_id: str = Field(..., description="Conversation identifier")
    audit_status: str = Field(..., description="Overall audit status")
    normalized_findings: list[NormalizedFinding] = Field(default_factory=list)
    correlated_incidents: list[CorrelatedIncident] = Field(default_factory=list)
    total_finding_count: int = Field(..., description="Total number of findings")
    unique_incident_count: int = Field(..., description="Number of unique incidents")
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    overall_risk_score: int = Field(..., description="Overall risk score 0-100")
    risk_classification: RiskClassification = Field(..., description="Risk classification")
    rule_engine_status: EngineExecutionStatus = Field(
        ..., description="Rule engine execution status"
    )
    invariant_engine_status: EngineExecutionStatus = Field(
        ..., description="Invariant engine execution status"
    )
    semantic_engine_status: EngineExecutionStatus = Field(
        ..., description="Semantic engine execution status"
    )
    engine_errors: dict[str, str] = Field(default_factory=dict)
    engine_execution_times_ms: dict[str, float] = Field(
        default_factory=dict, description="Per-engine execution time in milliseconds"
    )
    warnings: list[str] = Field(default_factory=list)
    analysis_timestamp: datetime = Field(..., description="Audit completion timestamp")


class BatchAuditRequest(BaseModel):
    """Request to audit a batch of conversations."""

    conversations: list[Conversation] = Field(
        ..., description="Conversations to audit", min_length=1
    )
    config: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional audit configuration (e.g., disable engines)",
    )


class BatchAuditResponse(BaseModel):
    """Batch audit result with aggregate statistics."""

    results: list[AuditResponse] = Field(default_factory=list)
    total_conversations: int = Field(..., description="Total conversations processed")
    successfully_audited: int = Field(..., description="Conversations fully audited")
    partially_audited: int = Field(..., description="Conversations partially audited")
    failed_conversations: int = Field(..., description="Conversations that failed")
    total_findings: int = Field(..., description="Total findings across all conversations")
    unique_incidents: int = Field(..., description="Unique incidents across all conversations")
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    risk_distribution: dict[str, int] = Field(default_factory=dict)

    @classmethod
    def from_orchestration_result(
        cls, result: BatchAuditOrchestrationResult
    ) -> "BatchAuditResponse":
        """Create from orchestration batch result."""
        audit_responses = []
        for r in result.results:
            audit_responses.append(
                AuditResponse(
                    conversation_id=r.conversation_id,
                    audit_status=r.audit_status,
                    normalized_findings=r.normalized_findings,
                    correlated_incidents=r.correlated_incidents,
                    total_finding_count=r.total_finding_count,
                    unique_incident_count=r.unique_incident_count,
                    severity_distribution=r.severity_distribution,
                    overall_risk_score=r.overall_risk_score,
                    risk_classification=r.risk_classification,
                    rule_engine_status=r.rule_engine_status,
                    invariant_engine_status=r.invariant_engine_status,
                    semantic_engine_status=r.semantic_engine_status,
                    engine_errors=r.engine_errors,
                    engine_execution_times_ms=r.engine_execution_times_ms,
                    warnings=r.warnings,
                    analysis_timestamp=r.analysis_timestamp,
                )
            )

        return cls(
            results=audit_responses,
            total_conversations=result.total_conversations,
            successfully_audited=result.successfully_audited,
            partially_audited=result.partially_audited,
            failed_conversations=result.failed_conversations,
            total_findings=result.total_findings,
            unique_incidents=result.unique_incidents,
            severity_distribution=result.severity_distribution,
            risk_distribution=result.risk_distribution,
        )


class ErrorResponse(BaseModel):
    """Standard error response."""

    error: str = Field(..., description="Error type")
    message: str = Field(..., description="Human-readable error message")
    details: dict[str, Any] | None = Field(default=None, description="Additional error details")
