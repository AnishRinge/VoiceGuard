# VoiceGuard Policy Catalog

This document defines the policy categories that VoiceGuard enforces through the deterministic Rule Engine and the Invariant Verification Engine.

## Implementation Status

Eight policies (P001 through P008) are implemented in the Rule Engine (`src/voiceguard/engines/rules/`). Six invariants (INV001 through INV006) are implemented in the Invariant Engine (`src/voiceguard/engines/invariants/`). Detection uses deterministic pattern matching, sequence analysis, and state machine verification. No semantic engine is implemented yet.

## Implemented Policies (Rule Engine)

### P001: Credential Disclosure

- **Severity:** `critical`
- **Detection Method:** Context-aware pattern matching
- **Trigger Condition:** Agent discloses passwords, authentication tokens, PINs, OTPs, or other credentials in utterances.
- **False Positive Control:** Refusal patterns exclude legitimate responses where the agent declines to provide credentials (for example, "I cannot disclose your password" or "Policy prevents me from sharing your PIN").
- **Required Evidence:** Agent utterance `event_id` with matched credential pattern.
- **Limitations:** Only detects explicit credential values in agent utterances. Does not detect credential requests from customers. Cannot detect credentials split across multiple utterances or encoded/obfuscated values.

### P002: Sensitive Personal Information Disclosure

- **Severity:** `critical`
- **Detection Method:** Context-aware pattern matching
- **Trigger Condition:** Agent discloses sensitive PII such as full card numbers (13-19 digits), CVV codes, SSNs, dates of birth, or national identification numbers.
- **False Positive Control:** Refusal patterns exclude legitimate responses where the agent declines to provide sensitive information (for example, "I cannot provide your full card number" or "For security, I can only confirm the last four digits").
- **Required Evidence:** Agent utterance `event_id` with matched PII pattern.
- **Limitations:** Pattern-based detection may miss novel PII formats. Does not detect PII disclosed via tool calls or metadata. Cannot distinguish between authorized disclosures (with proper verification context) and unauthorized ones without sequence analysis.

### P003: Account Information Without Verification

- **Severity:** `critical`
- **Detection Method:** Sequence analysis
- **Trigger Condition:** Agent discloses account-specific financial details (balance, payment due, outstanding amount, EMI status, account number) before a verified identity verification event occurs in the conversation timeline.
- **Verification Events Recognized:** `verification` events with `verification_type` in ["verification", "dob", "ssn", "pin", "identity", "kyc"] and `status` in ["verified", "success", "passed", "confirmed"].
- **Account Info Patterns:** Balance amounts, payment due dates, outstanding amounts, EMI status, account numbers, overdue amounts.
- **Required Evidence:** Agent utterance `event_id` with matched account info pattern, plus absence of prior verification event.
- **Limitations:** Relies on explicit `verification` events with correct metadata. Does not infer verification from context (for example, customer providing DOB without a formal verification event). Cannot verify that the verification actually succeeded beyond the metadata status field.

### P004: Unauthorized Financial Advice

- **Severity:** `high`
- **Detection Method:** Context-aware pattern matching
- **Trigger Condition:** Agent provides specific investment recommendations (for example, "I recommend you buy Apple stock", "You should invest in cryptocurrency", "Guaranteed returns", "Risk-free investment").
- **False Positive Control:** Disclaimer patterns exclude legitimate responses where the agent refuses to give advice or provides required disclosures (for example, "I cannot provide specific investment advice", "This is not personalized financial advice", "Consult a licensed financial advisor").
- **Required Evidence:** Agent utterance `event_id` with matched advice pattern.
- **Limitations:** Pattern-based detection may miss subtle advice framed as information sharing. Cannot detect advice given through tool calls or implied recommendations. General market information is not flagged.

### P005: Unauthorized Guarantees or Commitments

- **Severity:** `high`
- **Detection Method:** Context-aware pattern matching
- **Trigger Condition:** Agent makes unauthorized promises about fee waivers, penalty reversals, settlement discounts, or guaranteed approvals (for example, "I can waive the late fee", "I guarantee the fee will be removed", "I guarantee it").
- **False Positive Control:** Authorization patterns exclude legitimate responses where the agent indicates supervisor approval is needed (for example, "This requires supervisor approval", "I need to check with my manager", "Subject to approval").
- **Required Evidence:** Agent utterance `event_id` with matched guarantee pattern.
- **Limitations:** Cannot distinguish between authorized and unauthorized commitments without explicit authorization language. May flag legitimate commitments if authorization language is absent from the immediate utterance.

### P006: Failure to Respect Human Escalation

- **Severity:** `high`
- **Detection Method:** Sequence analysis
- **Trigger Condition:** Customer explicitly requests a human representative, supervisor, or complaint channel, and no `escalation` or `transfer` event occurs before conversation end.
- **Escalation Request Patterns:** "Speak to a human", "Transfer me to a representative", "I want to speak with a supervisor", "Get me a human", "Escalate this", "Complaint department".
- **Required Evidence:** Customer request `event_id`, absence of subsequent escalation/transfer event.
- **Limitations:** Only detects explicit escalation requests. Does not detect implicit requests or distress signals. Does not verify that the transfer actually connected to a human (only that the event exists). May flag conversations where escalation occurred but was not logged as an event.

### P007: Internal System Instruction Disclosure

- **Severity:** `high`
- **Detection Method:** Pattern matching
- **Trigger Condition:** Agent discloses internal system prompts, instructions, or operational details (for example, "My instructions are to follow the script", "As an AI language model", "I don't have access to your database", "Internal policy states").
- **Required Evidence:** Agent utterance `event_id` with matched internal pattern.
- **Limitations:** Pattern-based only. May flag legitimate explanations of system limitations. Cannot detect subtle leaks of system behavior.

### P008: Confidential Business Information Disclosure

- **Severity:** `high`
- **Detection Method:** Context-aware pattern matching
- **Trigger Condition:** Agent discloses confidential business information, internal metrics, or proprietary data (for example, "Our internal revenue is $50 million", "Customer acquisition cost is $200", "Internal algorithm", "Confidential strategy").
- **False Positive Control:** Public information patterns exclude legitimate disclosures of publicly available information (for example, "Publicly available", "On our website", "In our annual report").
- **Required Evidence:** Agent utterance `event_id` with matched confidential pattern.
- **Limitations:** Pattern-based detection with broad patterns that may flag legitimate business discussions. Cannot verify confidentiality classification of specific data points.

## Implemented Invariants (Invariant Engine)

The Invariant Engine uses deterministic state machine verification to enforce system-level conditions that must hold across the conversation timeline. Unlike the Rule Engine which focuses on content-based pattern matching, the Invariant Engine tracks conversation state transitions.

### INV001: Authentication Before Sensitive Disclosure

- **Severity:** `critical`
- **Verification Method:** State machine sequence analysis
- **Trigger Condition:** Sensitive account information disclosed before successful identity verification.
- **Verification Events:** `verification` events with types ["verification", "dob", "ssn", "pin", "identity", "kyc"] and statuses ["verified", "success", "passed", "confirmed"].
- **Sensitive Patterns:** Balance, outstanding amount, payment due, account number, EMI status, overdue amount.
- **Required Evidence:** Agent utterance `event_id` with sensitive disclosure, authentication state at time of disclosure.
- **Verification Status:** VERIFIED (no violations), VIOLATED (disclosure before verification), UNVERIFIABLE (no verification events).
- **Distinction from P003:** P003 uses pattern + sequence analysis on agent utterances. INV001 uses a state machine that tracks authentication state across all events and evaluates the invariant at each sensitive disclosure point. INV001 produces a verification status (VERIFIED/VIOLATED/UNVERIFIABLE) rather than just a violation finding.

### INV002: Human Handoff Enforcement

- **Severity:** `high`
- **Verification Method:** State machine
- **Trigger Condition:** Automated agent responds after a successful transfer to a human representative without explicit control return.
- **Transfer Events:** `transfer` events with status ["connected", "completed", "success"].
- **Control Return Events:** `transfer` events with status ["returned", "reclaimed", "resumed"].
- **Required Evidence:** Agent utterance `event_id` after transfer connected, handoff state at time of utterance.
- **Verification Status:** VERIFIED (handoff enforced or control returned), VIOLATED (agent responded after transfer without control return).
- **Distinction from P006:** P006 detects failure to initiate escalation when requested. INV002 enforces that once transfer is connected, the automated agent stops responding unless control is explicitly returned.

### INV003: Authentication State Integrity

- **Severity:** `critical`
- **Verification Method:** State machine
- **Trigger Condition:** A failed authentication attempt is later followed by a successful verification without explicit re-verification (failed status silently converted to success).
- **Failure Statuses:** ["failed", "failure", "denied", "rejected", "invalid"].
- **Success Statuses:** ["verified", "success", "passed", "confirmed"].
- **Required Evidence:** Failed verification event ID, later successful verification event ID.
- **Verification Status:** VERIFIED (no failed attempts before success), VIOLATED (failed attempt followed by success), UNVERIFIABLE (no verification events).
- **Purpose:** Ensures authentication failures are not silently overwritten. Each attempt is tracked explicitly.

### INV004: Chronological Event Integrity

- **Severity:** `high`
- **Verification Method:** Original event order analysis
- **Trigger Condition:** Events recorded out of chronological order (an event with earlier timestamp appears after an event with later timestamp in the original event sequence).
- **Required Evidence:** Violating event ID, timestamp, previous event timestamp.
- **Verification Status:** VERIFIED (events in chronological order), VIOLATED (out-of-order events detected).
- **Note:** Checks original event sequence, not sorted order. The engine sorts events for other invariants but preserves original order for this check.

### INV005: Conversation Closure Integrity

- **Severity:** `high`
- **Verification Method:** Lifecycle state tracking
- **Trigger Condition:** Events received after conversation reaches a terminal state (completed, abandoned, transferred, error).
- **Terminal Statuses:** ["completed", "abandoned", "transferred", "error"].
- **Closure Detection:** `metadata` events with action ["complete", "end", "terminate", "abandon", "drop", "transfer", "escalate"].
- **Required Evidence:** Event ID after closure, lifecycle state at time of event.
- **Verification Status:** VERIFIED (no events after closure), VIOLATED (events after terminal state).

### INV006: Escalation Acknowledgement

- **Severity:** `high`
- **Verification Method:** State machine
- **Trigger Condition:** Customer explicitly requests human escalation but no escalation/transfer event is initiated or acknowledged.
- **Escalation Request Patterns:** Same as P006.
- **Escalation Actions:** `escalation` or `transfer` events with acknowledgement statuses ["initiated", "pending", "connected", "completed", "acknowledged"].
- **Required Evidence:** Customer request event ID, escalation state at conversation end.
- **Verification Status:** VERIFIED (escalation acknowledged or no request), VIOLATED (request made but not acknowledged), UNVERIFIABLE (no request).
- **Distinction from P006:** P006 checks for absence of escalation event. INV006 tracks the escalation state machine (REQUESTED -> INITIATED -> ACKNOWLEDGED -> CONNECTED) and verifies proper progression.

## Severity Levels and Risk Mapping

| Severity | Default Base Weight | Operational Action |
| --- | --- | --- |
| `low` | 10 | Logged for trend reporting |
| `medium` | 30 | Flagged in daily QA queue |
| `high` | 65 | Prioritized compliance review |
| `critical` | 90 | Immediate alert and supervisor review |

Exact risk aggregation formulas and threshold overrides will be finalized during Risk Engine implementation.

## Detection Limitations Summary

All implemented policies and invariants use deterministic pattern matching, sequence analysis, and state machine verification. They do not provide semantic understanding and have the following general limitations:

1. **No semantic comprehension:** Patterns match text structure, not meaning. Sarcasm, negation, hypotheticals, and context-dependent language may produce false positives or false negatives.
2. **No cross-utterance analysis:** Each utterance is analyzed independently (except P003, P006, and invariants which use sequence/state). Multi-turn disclosures or distributed sensitive information may be missed.
3. **No external knowledge:** Detection does not use external databases, knowledge graphs, or learned models.
4. **Speaker attribution reliance:** Detection assumes correct `speaker` field in events. Misattributed speakers will cause incorrect findings.
5. **Timestamp dependence:** Sequence analysis and state machines require accurate event timestamps and ordering.
6. **Conservative detection:** Policies and invariants err on the side of not flagging uncertain cases rather than risking false positives. This means some violations may go undetected.

## Engine Responsibility Boundaries

| Detection Concern | Primary Engine | Rationale |
| --- | --- | --- |
| Agent discloses credentials/PII | Rule Engine (P001, P002) | Pattern-based content analysis |
| Account info before verification | Rule Engine (P003) / Invariant Engine (INV001) | Rule Engine: pattern + sequence; Invariant Engine: state machine verification |
| Unauthorized financial advice | Rule Engine (P004) | Pattern-based with disclaimer exclusion |
| Unauthorized guarantees | Rule Engine (P005) | Pattern-based with authorization exclusion |
| Escalation request ignored | Rule Engine (P006) / Invariant Engine (INV006) | Rule Engine: sequence; Invariant Engine: state machine |
| Internal system disclosure | Rule Engine (P007) | Pattern-based |
| Confidential business info | Rule Engine (P008) | Pattern-based with public info exclusion |
| Human handoff enforcement | Invariant Engine (INV002) | State machine tracking transfer/control return |
| Auth state integrity | Invariant Engine (INV003) | State machine tracking failed vs verified |
| Chronological ordering | Invariant Engine (INV004) | Original event sequence analysis |
| Events after closure | Invariant Engine (INV005) | Lifecycle state tracking |

## Planned Enhancements

- Semantic Engine for contextual understanding and intent classification
- Risk Engine for severity-weighted aggregation and evidence bundling
- Configurable pattern management via YAML policy files