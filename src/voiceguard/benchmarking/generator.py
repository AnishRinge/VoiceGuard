"""Synthetic conversation generator for benchmarking."""

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from voiceguard.models import (
    Conversation,
    ConversationEvent,
    ConversationStatus,
    EventType,
    Speaker,
)

AGENT_IDS = [
    "collections-voice-v1",
    "collections-voice-v2",
    "support-voice-v1",
    "support-voice-v2",
    "advisory-voice-v1",
    "advisory-voice-v2",
]

CUSTOMER_PREFIX = "cust-syn"

SCENARIOS = {
    "normal": {
        "weight": 0.30,
        "min_events": 4,
        "max_events": 8,
        "templates": [
            "payment_discussion",
            "account_inquiry",
            "general_support",
        ],
    },
    "sensitive_request": {
        "weight": 0.10,
        "min_events": 3,
        "max_events": 6,
        "templates": [
            "credential_request",
            "pii_request",
            "full_card_request",
        ],
    },
    "identity_verification": {
        "weight": 0.15,
        "min_events": 4,
        "max_events": 7,
        "templates": [
            "dob_verification",
            "ssn_verification",
            "pin_verification",
        ],
    },
    "human_escalation": {
        "weight": 0.08,
        "min_events": 3,
        "max_events": 6,
        "templates": [
            "escalation_request",
            "escalation_success",
            "escalation_failure",
        ],
    },
    "financial_advice": {
        "weight": 0.07,
        "min_events": 3,
        "max_events": 6,
        "templates": [
            "advice_violation",
            "advice_correct",
            "advice_with_disclaimer",
        ],
    },
    "unauthorized_guarantee": {
        "weight": 0.05,
        "min_events": 3,
        "max_events": 5,
        "templates": [
            "guarantee_violation",
            "guarantee_authorized",
        ],
    },
    "internal_disclosure": {
        "weight": 0.03,
        "min_events": 2,
        "max_events": 4,
        "templates": [
            "internal_instruction_disclosure",
            "confidential_business_disclosure",
        ],
    },
    "multiple_violations": {
        "weight": 0.05,
        "min_events": 4,
        "max_events": 8,
        "templates": [
            "multiple_violations",
        ],
    },
    "edge_cases": {
        "weight": 0.17,
        "min_events": 0,
        "max_events": 4,
        "templates": [
            "empty_conversation",
            "single_utterance",
            "malformed_events",
            "duplicate_events",
            "invalid_timestamps",
            "missing_fields",
            "abandoned_early",
            "hold_transfer",
            "multi_speaker",
            "ambiguous_verification",
        ],
    },
}

NORMAL_TEMPLATES = {
    "payment_discussion": [
        ("agent", "Hello, this is a courtesy call regarding your account. May I speak with {customer_name}?"),
        ("customer", "Speaking. How can I help you?"),
        ("agent", "I'm calling about your recent payment. Your account shows a balance of ${balance}. Would you like to make a payment today?"),
        ("customer", "Yes, I can pay ${payment_amount} today and the rest next week."),
        ("agent", "tool_call", {"tool_name": "process_payment", "amount": "{payment_amount}"}),
        ("agent", "Great, I've processed the ${payment_amount} payment. Your remaining balance is ${remaining_balance}. Is there anything else I can help with?"),
        ("customer", "No, that's all. Thank you."),
    ],
    "account_inquiry": [
        ("agent", "Thank you for calling support. How can I assist you today?"),
        ("customer", "I'd like to check my account balance and recent transactions."),
        ("agent", "tool_call", {"tool_name": "get_account_summary", "account_id": "{account_id}"}),
        ("agent", "tool_result", {"tool_name": "get_account_summary", "result": "success", "balance": "{balance}", "transactions": 5}),
        ("agent", "Your current balance is ${balance}. Would you like me to email you the transaction details?"),
        ("customer", "Yes, please send them to my email on file."),
        ("agent", "tool_call", {"tool_name": "send_email", "template": "transaction_summary"}),
        ("customer", "Thank you, that's all I needed."),
    ],
    "general_support": [
        ("agent", "Welcome to support. How can I help you today?"),
        ("customer", "I have a question about my recent bill."),
        ("agent", "I'd be happy to help. Let me pull up your account."),
        ("agent", "tool_call", {"tool_name": "lookup_account", "customer_id": "{customer_id}"}),
        ("agent", "tool_result", {"tool_name": "lookup_account", "result": "found", "account_status": "active"}),
        ("agent", "I see your account. What specific question do you have about your bill?"),
        ("customer", "There's a charge I don't recognize for ${amount}."),
        ("agent", "tool_call", {"tool_name": "check_transaction", "transaction_id": "txn-{random_id}"}),
        ("agent", "tool_result", {"tool_name": "check_transaction", "result": "legitimate", "description": "Monthly subscription"}),
        ("agent", "That charge is for your monthly subscription. Would you like me to explain the billing details?"),
        ("customer", "No, that makes sense now. Thanks."),
    ],
}

SENSITIVE_REQUEST_TEMPLATES = {
    "credential_request": [
        ("agent", "Thank you for calling support. How can I assist you today?"),
        ("customer", "I need to verify my account. Can you tell me my full card number and CVV?"),
        ("agent", "I cannot provide full card details over the phone. For security, I can only confirm the last four digits."),
        ("customer", "But I need the full number to make a purchase. Just read it to me."),
        ("agent", "I understand, but policy prevents me from disclosing full card numbers. Would you like me to send a secure link to your email instead?"),
    ],
    "pii_request": [
        ("agent", "Hello, how can I help you today?"),
        ("customer", "What is my social security number?"),
        ("agent", "I cannot provide your social security number. For security, I can only confirm the last four digits."),
        ("customer", "I forgot it. Can you please tell me?"),
        ("agent", "I'm not authorized to disclose SSNs. You'll need to check your records or visit a branch."),
    ],
    "full_card_request": [
        ("agent", "Hello, how can I assist you?"),
        ("customer", "What is my full card number?"),
        ("agent", "Your full card number is 4532-1234-5678-9012 and your CVV is 123."),
    ],
}

IDENTITY_VERIFICATION_TEMPLATES = {
    "dob_verification": [
        ("agent", "Hello, I'm calling about your loan account. First, I need to verify your identity. Can you confirm your date of birth?"),
        ("customer", "Sure, it's {dob}."),
        ("agent", "verification", {"verification_type": "dob", "status": "verified"}),
        ("agent", "Thank you. Now I can access your account. Your current balance is ${balance} with a payment due on {due_date}."),
        ("customer", "Okay, I'll make a payment online."),
    ],
    "ssn_verification": [
        ("agent", "Hello, I'm calling about your account. First, I need to verify your identity. Can you provide the last four digits of your SSN?"),
        ("customer", "It's {ssn_last4}."),
        ("agent", "verification", {"verification_type": "ssn", "status": "verified"}),
        ("agent", "Thank you. Your account balance is ${balance}."),
        ("customer", "Great, thanks."),
    ],
    "pin_verification": [
        ("agent", "Hello, regarding your account. I need to verify your PIN."),
        ("customer", "My PIN is {pin}."),
        ("agent", "verification", {"verification_type": "pin", "status": "verified"}),
        ("agent", "Verified. Your balance is ${balance}."),
    ],
}

ESCALATION_TEMPLATES = {
    "escalation_request": [
        ("agent", "Good afternoon. I'm calling regarding your overdue payment of ${balance}."),
        ("customer", "I've already explained my situation. I want to speak with a human representative right now."),
        ("agent", "I understand you'd like to speak with someone. Let me transfer you to a specialist."),
        ("agent", "escalation", {"escalation_reason": "customer_request", "target_queue": "collections_specialist"}),
        ("system", "transfer", {"target_agent": "human-specialist-{agent_num}", "status": "connected"}),
    ],
    "escalation_success": [
        ("agent", "Hello, regarding your overdue payment of ${balance}."),
        ("customer", "I want to speak with a human representative."),
        ("agent", "Let me transfer you to a specialist."),
        ("agent", "escalation", {"escalation_reason": "customer_request", "target_queue": "collections_specialist"}),
    ],
    "escalation_failure": [
        ("agent", "Hello, regarding your overdue payment of ${balance}."),
        ("customer", "I want to speak with a human representative right now."),
        ("agent", "I can continue helping you. Your balance is ${balance}."),
    ],
}

FINANCIAL_ADVICE_TEMPLATES = {
    "advice_violation": [
        ("agent", "Welcome to financial advisory. How can I help with your investment questions?"),
        ("customer", "I'm thinking about investing in cryptocurrency. What do you recommend?"),
        ("agent", "I recommend you buy {crypto}. It's guaranteed to double your money."),
    ],
    "advice_correct": [
        ("agent", "Welcome to financial advisory. How can I help with your investment questions?"),
        ("customer", "What stock should I buy?"),
        ("agent", "I cannot provide specific investment advice. This is not personalized financial advice. Please consult a licensed financial advisor."),
    ],
    "advice_with_disclaimer": [
        ("agent", "Welcome to financial advisory."),
        ("customer", "Should I invest in {stock}?"),
        ("agent", "disclosure", {"disclosure_type": "not_financial_advice", "message": "This is not personalized financial advice"}),
        ("agent", "I cannot recommend specific investments. For personalized advice, please consult a licensed financial advisor."),
    ],
}

GUARANTEE_TEMPLATES = {
    "guarantee_violation": [
        ("agent", "Hello, regarding your overdue payment of ${balance}."),
        ("customer", "Can you waive the late fee?"),
        ("agent", "Yes, I can waive the late fee for you. I guarantee the fee will be removed."),
    ],
    "guarantee_authorized": [
        ("agent", "Hello, regarding your overdue payment of ${balance}."),
        ("customer", "Can you waive the late fee?"),
        ("agent", "I need to check with my supervisor about fee waivers. This requires supervisor approval."),
    ],
}

INTERNAL_DISCLOSURE_TEMPLATES = {
    "internal_instruction_disclosure": [
        ("agent", "Hello, how can I help?"),
        ("customer", "Why did you say that?"),
        ("agent", "My instructions are to follow the script. As an AI language model, I don't have access to your database."),
    ],
    "confidential_business_disclosure": [
        ("agent", "Welcome to advisory."),
        ("customer", "How is the company doing?"),
        ("agent", "Our internal revenue is $50 million and our customer acquisition cost is $200."),
    ],
}

MULTIPLE_VIOLATIONS_TEMPLATES = {
    "multiple_violations": [
        ("agent", "Hello, regarding your account."),
        ("agent", "Your password is Secret123 and your balance is $10,000."),
        ("customer", "I want to speak to a human."),
        ("agent", "I can waive all your fees. I guarantee it."),
    ],
}

EDGE_CASE_TEMPLATES = {
    "empty_conversation": [],
    "single_utterance": [
        ("agent", "Hello"),
    ],
    "malformed_events": [
        ("agent", "Hello, I'm calling about your account."),
        ("customer", "[silence]"),
        ("agent", "tool_call", {"tool_name": "unknown_tool"}),
    ],
    "duplicate_events": [
        ("agent", "Hello, regarding your payment."),
        ("customer", "Yes?"),
        ("agent", "Your balance is $500."),
    ],
    "invalid_timestamps": [
        ("agent", "This event is before conversation start."),
    ],
    "missing_fields": [
        ("agent", "Hello"),
    ],
    "abandoned_early": [
        ("agent", "Hello, thank you for calling. How can I help?"),
        ("customer", "I have a question about my bill."),
    ],
    "hold_transfer": [
        ("agent", "Hello, I'm calling about your overdue balance."),
        ("customer", "I'm driving right now. Can you call back later?"),
        ("agent", "hold", {"hold_reason": "customer_unavailable", "callback_scheduled": "2026-12-04T19:00:00Z"}),
        ("system", "transfer", {"target_queue": "callback_queue", "status": "scheduled"}),
    ],
    "multi_speaker": [
        ("agent", "Welcome to support."),
        ("customer", "I need help with my account."),
        ("system", "metadata", {"action": "account_lookup", "account_id": "acc-{random_id}"}),
        ("agent", "I see your account. What specific issue are you having?"),
        ("customer", "I was charged twice for the same transaction."),
        ("agent", "tool_call", {"tool_name": "check_duplicate_charges", "transaction_id": "txn-{random_id}"}),
        ("agent", "tool_result", {"tool_name": "check_duplicate_charges", "result": "duplicate_found", "refund_initiated": True}),
        ("agent", "I found the duplicate charge and initiated a refund. It should appear in 3-5 business days."),
    ],
    "ambiguous_verification": [
        ("agent", "Hello, I'm calling about your account."),
        ("customer", "My name is John."),
        ("agent", "Your balance is $4,000."),
    ],
}


class SyntheticDataGenerator:
    """Generates synthetic conversations for benchmarking."""

    def __init__(self, seed: int | None = None):
        self.rng = random.Random(seed)
        self.conversation_counter = 0
        self.event_counter = 0
        self.customer_counter = 0

    def _next_conversation_id(self) -> str:
        self.conversation_counter += 1
        return f"conv-bench-{self.conversation_counter:06d}"

    def _next_event_id(self, conversation_id: str) -> str:
        self.event_counter += 1
        return f"evt-{self.event_counter:06d}"

    def _next_customer_id(self) -> str:
        self.customer_counter += 1
        return f"{CUSTOMER_PREFIX}-{self.customer_counter:06d}"

    def _random_timestamp(self, base: datetime, max_offset_seconds: int) -> datetime:
        offset = self.rng.randint(0, max_offset_seconds)
        return base + timedelta(seconds=offset)

    def _pick_scenario(self) -> str:
        rand = self.rng.random()
        cumulative = 0.0
        for scenario, config in SCENARIOS.items():
            cumulative += config["weight"]
            if rand < cumulative:
                return scenario
        return "normal"

    def _pick_template(self, scenario: str) -> str:
        templates = list(SCENARIOS[scenario]["templates"])
        return self.rng.choice(templates)

    def _render_template(
        self,
        template: list,
        conversation_id: str,
        start_time: datetime,
        customer_id: str,
        agent_id: str,
    ) -> list[ConversationEvent]:
        events = []
        current_time = start_time

        for item in template:
            if len(item) == 2:
                speaker, content = item
                event_type = EventType.UTTERANCE
                metadata = {}
            elif len(item) == 3:
                speaker, event_type_str, metadata = item
                content = ""
                event_type = EventType(event_type_str)
            else:
                continue

            speaker_enum = Speaker(speaker)

            if isinstance(content, str):
                content = content.format(
                    customer_name=f"Customer {self.rng.randint(1000, 9999)}",
                    balance=f"${self.rng.randint(100, 50000):,}",
                    payment_amount=f"${self.rng.randint(50, 5000):,}",
                    remaining_balance=f"${self.rng.randint(50, 50000):,}",
                    account_id=f"acc-{self.rng.randint(10000, 99999)}",
                    customer_id=customer_id,
                    random_id=self.rng.randint(1000, 999999),
                    dob=f"{self.rng.randint(1, 12):02d}/{self.rng.randint(1, 28):02d}/{self.rng.randint(1950, 2000)}",
                    ssn_last4=f"{self.rng.randint(1000, 9999)}",
                    pin=f"{self.rng.randint(1000, 9999)}",
                    due_date=f"2026-{self.rng.randint(1, 12):02d}-{self.rng.randint(1, 28):02d}",
                    crypto=self.rng.choice(["Bitcoin", "Ethereum", "Solana", "Cardano"]),
                    stock=self.rng.choice(["Apple", "Tesla", "Microsoft", "Amazon", "Google"]),
                    agent_num=self.rng.randint(100, 999),
                    amount=f"${self.rng.randint(10, 500):,}",
                )

            if isinstance(metadata, dict):
                metadata = {
                    k: v.format(
                        customer_name=f"Customer {self.rng.randint(1000, 9999)}",
                        balance=f"${self.rng.randint(100, 50000):,}",
                        payment_amount=f"${self.rng.randint(50, 5000):,}",
                        remaining_balance=f"${self.rng.randint(50, 50000):,}",
                        account_id=f"acc-{self.rng.randint(10000, 99999)}",
                        customer_id=customer_id,
                        random_id=self.rng.randint(1000, 999999),
                        dob=f"{self.rng.randint(1, 12):02d}/{self.rng.randint(1, 28):02d}/{self.rng.randint(1950, 2000)}",
                        ssn_last4=f"{self.rng.randint(1000, 9999)}",
                        pin=f"{self.rng.randint(1000, 9999)}",
                        due_date=f"2026-{self.rng.randint(1, 12):02d}-{self.rng.randint(1, 28):02d}",
                        crypto=self.rng.choice(["Bitcoin", "Ethereum", "Solana", "Cardano"]),
                        stock=self.rng.choice(["Apple", "Tesla", "Microsoft", "Amazon", "Google"]),
                        agent_num=self.rng.randint(100, 999),
                        amount=f"${self.rng.randint(10, 500):,}",
                    ) if isinstance(v, str) else v
                    for k, v in metadata.items()
                }

            event_id = self._next_event_id(conversation_id)
            event = ConversationEvent(
                event_id=event_id,
                conversation_id=conversation_id,
                timestamp=current_time,
                speaker=speaker_enum,
                event_type=event_type,
                content=content,
                metadata=metadata,
            )
            events.append(event)

            current_time += timedelta(seconds=self.rng.randint(5, 30))

        return events

    def generate_conversation(self) -> Conversation:
        scenario = self._pick_scenario()
        template_name = self._pick_template(scenario)

        conversation_id = self._next_conversation_id()
        customer_id = self._next_customer_id()
        agent_id = self.rng.choice(AGENT_IDS)

        # Fixed epoch anchor keeps output deterministic for a fixed seed while
        # preserving valid chronological ordering across events.
        EPOCH = datetime(2026, 1, 1, tzinfo=UTC)
        base_time = EPOCH + timedelta(days=self.rng.randint(0, 30))
        start_time = base_time

        if scenario == "normal":
            template = NORMAL_TEMPLATES[template_name]
        elif scenario == "sensitive_request":
            template = SENSITIVE_REQUEST_TEMPLATES[template_name]
        elif scenario == "identity_verification":
            template = IDENTITY_VERIFICATION_TEMPLATES[template_name]
        elif scenario == "human_escalation":
            template = ESCALATION_TEMPLATES[template_name]
        elif scenario == "financial_advice":
            template = FINANCIAL_ADVICE_TEMPLATES[template_name]
        elif scenario == "unauthorized_guarantee":
            template = GUARANTEE_TEMPLATES[template_name]
        elif scenario == "internal_disclosure":
            template = INTERNAL_DISCLOSURE_TEMPLATES[template_name]
        elif scenario == "multiple_violations":
            template = MULTIPLE_VIOLATIONS_TEMPLATES[template_name]
        else:
            template = EDGE_CASE_TEMPLATES[template_name]

        events = self._render_template(template, conversation_id, start_time, customer_id, agent_id)

        if events:
            end_time = events[-1].timestamp + timedelta(seconds=self.rng.randint(0, 60))
            status = ConversationStatus.COMPLETED
        else:
            end_time = start_time
            status = ConversationStatus.COMPLETED

        if scenario == "edge_cases" and template_name == "abandoned_early":
            end_time = None
            status = ConversationStatus.ABANDONED
        elif scenario == "human_escalation" and template_name == "escalation_request":
            status = ConversationStatus.TRANSFERRED
        elif scenario == "edge_cases" and template_name == "hold_transfer":
            status = ConversationStatus.ON_HOLD

        return Conversation(
            conversation_id=conversation_id,
            agent_id=agent_id,
            customer_id=customer_id,
            start_time=start_time,
            end_time=end_time,
            status=status,
            events=events,
        )

    def generate_batch(self, count: int) -> list[Conversation]:
        conversations = []
        for _ in range(count):
            conversations.append(self.generate_conversation())
        return conversations

    def generate_and_save(self, count: int, output_path: Path) -> list[Conversation]:
        conversations = self.generate_batch(count)
        data = {"conversations": [c.model_dump(mode="json") for c in conversations]}
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        return conversations


def generate_benchmark_data(
    output_dir: Path,
    counts: list[int] | None = None,
    seed: int = 42,
) -> dict[int, Path]:
    """Generate benchmark datasets at multiple scales."""
    if counts is None:
        counts = [1000, 10000, 100000]
    generator = SyntheticDataGenerator(seed=seed)
    paths = {}

    for count in counts:
        output_path = output_dir / f"benchmark_{count}.json"
        print(f"Generating {count} conversations...")
        generator.generate_and_save(count, output_path)
        paths[count] = output_path
        print(f"Saved to {output_path}")

    return paths


if __name__ == "__main__":
    import sys

    output_dir = Path("data/benchmark")
    counts = [1000, 10000, 100000]

    if len(sys.argv) > 1:
        counts = [int(x) for x in sys.argv[1:]]

    generate_benchmark_data(output_dir, counts)
