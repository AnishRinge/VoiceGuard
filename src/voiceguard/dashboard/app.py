"""Premium Streamlit dashboard application for VoiceGuard."""

from __future__ import annotations

import json
import logging
import os
from html import escape as html_escape
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from voiceguard.config import get_settings
from voiceguard.dashboard.data_loader import (
    conversation_to_dict,
    get_available_conversation_ids,
    get_conversation_by_id,
)
from voiceguard.dashboard.sync_api_client import create_sync_api_client
from voiceguard.models import Conversation

logger = logging.getLogger(__name__)
MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024

st.set_page_config(
    page_title="VoiceGuard",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded",
)

CSS = """
<style>
:root {
  --bg: #101827; --panel: #192538; --panel-2: #202f45; --ink: #f1f5fb;
  --muted: #b3bfd0; --line: #34445c; --navy: #dce8f8; --blue: #7c9cff;
  --green: #5bd0b0; --amber: #f1bd61; --red: #ff7b83;
}
.block-container {padding-top: 1.75rem; padding-bottom: 3rem; max-width: 1380px;}
[data-testid="stHeader"] {display:none!important;}
[data-testid="stAppViewContainer"] {background:var(--bg);}
[data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"] {color:var(--ink);}
[data-testid="stAppViewContainer"] {color:var(--ink);}
[data-testid="stButton"] button {transition:all .16s ease; border-radius:7px;}
[data-testid="stButton"] button:hover {border-color:#315efb; transform:translateY(-1px);}
[data-testid="stFileUploader"] section {background:var(--panel); border:1px dashed #71829b; border-radius:10px;}
[data-testid="stFileUploader"] button {background:#293a53!important; color:var(--ink)!important;
  border:1px solid #536781!important;}
[data-testid="stFileUploader"] button * {color:var(--ink)!important;}
[data-testid="stFileUploader"] small,
[data-testid="stFileUploader"] span {color:var(--muted)!important;}
[data-testid="stSidebar"] {background: #101827; border-right: 1px solid #202c40;}
[data-testid="stSidebar"] * {color: #dfe7f5;}
[data-testid="stSidebar"] [data-testid="stRadio"] label {padding: 8px 10px; border-radius: 7px;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-selected="true"] {background: #24344e;}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] {gap: 2px;}
.vg-brand {font-size: 20px; font-weight: 750; letter-spacing: -0.35px; margin: 8px 0 2px;}
.vg-brand-sub {font-size: 12px; color: #91a0b7; margin-bottom: 22px;}
.vg-header {display:flex; align-items:center; justify-content:space-between; margin:0 0 18px;
  border-bottom:1px solid var(--line); padding-bottom:14px;}
.vg-page-title {font-size: 22px; font-weight: 750; color: var(--ink); letter-spacing:-0.35px;}
.vg-page-kicker {font-size:12px; color:var(--muted); margin-top:3px;}
.vg-card {background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:18px;
  box-shadow:0 1px 2px rgba(0,0,0,.12); overflow-wrap:normal; word-break:normal;}
.vg-metrics {display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,170px),1fr));
  gap:12px; margin:6px 0 16px;}
.vg-card-flat {background:var(--panel); color:var(--ink); border:1px solid var(--line); border-radius:8px; padding:14px;}
.vg-label {font-size:12px; color:var(--muted); font-weight:650; text-transform:uppercase; letter-spacing:.04em;}
.vg-value {font-size:28px; line-height:1.1; font-weight:740; color:var(--ink); margin-top:8px;}
.vg-detail {font-size:12px; color:var(--muted); margin-top:7px;}
.vg-section {font-size:16px; font-weight:720; color:var(--ink); margin:22px 0 10px;}
.vg-muted {color:var(--muted); font-size:13px;}
.vg-status {display:inline-flex; align-items:center; gap:7px; font-size:12px; font-weight:700;
  border-radius:999px; padding:5px 9px; border:1px solid var(--line); background:#24344e; color:#f1f5fb;}
.vg-dot {width:7px;height:7px;border-radius:50%;background:#9aa4b2;}
.vg-dot.ok {background:#20a486}.vg-dot.warn {background:#d59632}.vg-dot.bad {background:#d1495b}
.risk-critical {color:#ff858b!important}.risk-high {color:#ffc46b!important}.risk-medium {color:#f4d36f!important}.risk-low {color:#62d6b5!important}
.risk-no-findings {color:#62d6b5!important}
.vg-finding {border:1px solid var(--line); border-left-width:3px; border-radius:8px; padding:12px 14px; margin:8px 0;
  background:var(--panel); color:var(--ink);}
.vg-finding-critical {border-left-color:#ff7b83}.vg-finding-high {border-left-color:#f1a94f}
.vg-finding-medium {border-left-color:#e9cf58}.vg-finding-low {border-left-color:#5bd0b0}
.vg-timeline {border-left:1px solid #dce3ec; margin:4px 0 4px 8px; padding-left:16px;}
.vg-event {position:relative; padding:7px 10px 10px; margin:6px 0; border:1px solid var(--line);
  border-radius:8px; background:var(--panel); color:var(--ink);}
.vg-event:before {content:""; position:absolute; left:-21px; top:14px; width:9px; height:9px;
  border-radius:50%; background:#7c9cff; border:2px solid var(--panel);}
.vg-event.customer:before {background:#a9b8cb}.vg-speaker {font-size:11px; font-weight:750;
  text-transform:uppercase; letter-spacing:.05em; color:#9bb2ff}.vg-event.customer .vg-speaker {color:#bdc9d8;}
.vg-highlight {border-color:#e9b957; background:#392f20;}
.vg-highlight:before {background:#e9b957!important;}
.stChatMessage {background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:6px 0;}
.vg-engine {transition:box-shadow .16s ease, transform .16s ease;}
.vg-engine:hover {box-shadow:0 6px 20px rgba(16,24,40,.07); transform:translateY(-1px);}
.vg-engine {border:1px solid var(--line); border-radius:8px; padding:14px; background:var(--panel); color:var(--ink);}
.vg-engine-name {font-weight:750; color:var(--ink); font-size:14px;}
.vg-architecture {display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px;
  border:1px solid var(--line); border-radius:10px; padding:18px; background:var(--panel);}
.vg-architecture-stage {border:1px solid var(--line);border-radius:8px;padding:14px;background:var(--panel-2);color:var(--ink);}
.vg-architecture-stage strong {display:block;margin-bottom:5px;color:var(--ink);}
.vg-node {border:1px solid var(--line); border-radius:7px; padding:9px 11px; font-size:12px; font-weight:700;
  background:var(--panel-2); color:var(--ink)}.vg-arrow {color:var(--muted);font-weight:750;}
div[data-testid="stMetric"] {background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:9px;padding:14px;}
div[data-testid="stMetric"] * {color:var(--ink);}
[data-testid="stVerticalBlockBorderWrapper"] {border-color:var(--line)!important;}
[data-testid="stWidgetLabel"], [data-testid="stCaptionContainer"] {color:var(--muted);}
[data-testid="stAlert"] {background:var(--panel-2)!important; color:var(--ink)!important;
  border:1px solid var(--line)!important;}
[data-testid="stAlert"] p, [data-testid="stAlert"] span {color:var(--ink)!important;}
[data-testid="stAlertContainer"] {background:var(--panel-2)!important; color:var(--ink)!important;
  border-color:var(--line)!important;}
[data-testid="stAlertContainer"] * {color:var(--ink)!important;}
@media (max-width: 1100px) {
  [data-testid="stHorizontalBlock"] {flex-wrap:wrap!important;}
  [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
    flex:1 1 100%!important; width:100%!important; min-width:0!important;
  }
  .vg-architecture {grid-template-columns:repeat(2,minmax(0,1fr));}
}
</style>
"""


def init_session_state() -> None:
    if "api_client" not in st.session_state:
        st.session_state.api_client = create_sync_api_client(
            base_url=os.getenv("VOICEGUARD_API_BASE_URL", "http://localhost:8000")
        )
    st.session_state.setdefault("audit_history", [])
    st.session_state.setdefault("batch_audit_history", [])


def api_status() -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    try:
        with st.session_state.api_client as client:
            health = client.health_check()
            policies = client.list_policies()
        return health, policies, None
    except Exception:
        logger.exception("VoiceGuard API status check failed")
        return None, None, "The VoiceGuard service is unavailable. Check that the API is running."


def friendly_error(error: Exception, action: str) -> str:
    """Translate backend and validation exceptions into user-facing guidance."""
    logger.error("%s failed", action, exc_info=(type(error), error, error.__traceback__))
    status_code = getattr(error, "status_code", None)
    if status_code == 400 or status_code == 422:
        return "The conversation could not be validated. Check the required conversation details and try again."
    if status_code == 409:
        return "This conversation was already processed by the service. Select another sample or upload a uniquely identified conversation."
    if status_code == 413:
        return "The batch exceeds the service limit of 100 conversations. Reduce the selection and try again."
    if status_code == 503:
        return "The audit service is temporarily unavailable. Try again shortly."
    if isinstance(error, (TimeoutError,)):
        return "The request took too long. Try again when the service is available."
    if "timeout" in type(error).__name__.lower():
        return "The request took too long. Try again when the service is available."
    if "connect" in type(error).__name__.lower():
        return "Could not connect to the VoiceGuard service. Check the API connection and try again."
    return f"{action} could not be completed. Please review the input and try again."


def engine_status_label(status: Any) -> tuple[str, str, str]:
    """Return a friendly label, badge tone, and explanation for an engine status."""
    normalized = str(status).lower()
    labels = {
        "completed": ("Completed", "ok", "Checks ran successfully."),
        "skipped": ("Not run", "warn", "This check was disabled for the audit."),
        "unavailable": ("Unavailable", "warn", "The required analysis provider was unavailable."),
        "error": ("Could not complete", "bad", "The check encountered an issue; other results may still be available."),
    }
    return labels.get(normalized, ("Status unknown", "warn", "No additional status information is available."))


def detection_label(method: Any) -> str:
    return {
        "pattern_match": "Pattern-based policy check",
        "sequence_analysis": "Conversation sequence check",
        "context_aware": "Context-aware policy check",
        "heuristic": "Heuristic policy check",
    }.get(str(method).lower(), "VoiceGuard detection check")


def load_uploaded_conversations(uploaded: Any) -> list[Conversation]:
    if uploaded.size > MAX_UPLOAD_SIZE_BYTES:
        raise ValueError("file_too_large")
    data = json.loads(uploaded.getvalue().decode("utf-8"))
    raw = data.get("conversations", [data]) if isinstance(data, dict) else data
    if not isinstance(raw, list) or not raw or any(not isinstance(item, dict) for item in raw):
        raise ValueError("invalid_conversation_list")
    return [Conversation(**item) for item in raw]


def status_badge(label: str, tone: str = "ok") -> str:
    safe_tone = tone if tone in {"ok", "warn", "bad"} else "warn"
    return (
        f'<span class="vg-status"><span class="vg-dot {safe_tone}"></span>'
        f"{html_escape(label)}</span>"
    )


def card(label: str, value: Any, detail: str = "") -> str:
    detail_html = f'<div class="vg-detail">{html_escape(str(detail))}</div>' if detail else ""
    return (
        '<div class="vg-card">'
        f'<div class="vg-label">{html_escape(str(label))}</div>'
        f'<div class="vg-value">{html_escape(str(value))}</div>'
        f"{detail_html}"
        "</div>"
    )


def render_card_grid(cards: list[str] | tuple[str, ...]) -> None:
    st.markdown(
        '<div class="vg-metrics">' + "".join(cards) + "</div>",
        unsafe_allow_html=True,
    )


def render_sidebar() -> str:
    with st.sidebar:
        st.markdown(
            '<div class="vg-brand">VoiceGuard</div>'
            '<div class="vg-brand-sub">AI Voice Agent Safety</div>',
            unsafe_allow_html=True,
        )
        health, policies, error = api_status()
        if health:
            st.markdown(status_badge("API connected", "ok"), unsafe_allow_html=True)
        else:
            st.markdown(status_badge("API offline", "bad"), unsafe_allow_html=True)
        st.markdown('<div style="height:14px"></div>', unsafe_allow_html=True)
        page = st.radio(
            "Workspace",
            ["Overview", "Audit Conversations", "How It Works", "Performance", "Policies & Configuration"],
            label_visibility="collapsed",
        )
        st.markdown('<div style="height:18px"></div>', unsafe_allow_html=True)
        if health:
            st.caption(f"{health.get('environment', 'unknown')} · v{health.get('version', 'unknown')}")
        elif error:
            st.caption("Backend unavailable")
    return page


def render_conversation_timeline(
    conversation: Conversation,
    findings: list[dict[str, Any]] | None = None,
) -> None:
    event_to_findings: dict[str, list[str]] = {}
    for finding in findings or []:
        title = str(finding.get("policy_or_invariant_name", "Safety check"))
        for event_id in finding.get("event_ids", []):
            event_to_findings.setdefault(event_id, []).append(title)

    for event in conversation.get_sorted_events():
        speaker = event.speaker.value
        display_name = {"agent": "Voice agent", "customer": "Customer", "system": "System"}.get(
            speaker, "Conversation event"
        )
        avatar = {"agent": "🤖", "customer": "👤", "system": "◈"}.get(speaker, "•")
        with st.chat_message(name=display_name, avatar=avatar):
            st.caption(
                f"{event.timestamp.strftime('%b %d, %Y · %I:%M:%S %p')} · "
                f"{event.event_type.value.replace('_', ' ').title()}"
            )
            st.write(event.content or "Conversation event recorded.")
            if event.event_id in event_to_findings:
                st.warning(
                    "Referenced by: " + ", ".join(dict.fromkeys(event_to_findings[event.event_id]))
                )


def engine_config(prefix: str) -> dict[str, bool]:
    settings = get_settings()
    semantic_available = settings.semantic_provider.lower() != "disabled"
    cols = st.columns(3)
    with cols[0].container(border=True):
        rule = st.toggle("Rule engine", value=True, key=f"{prefix}_rule")
        st.caption("Deterministic checks for policy violations in agent messages.")
    with cols[1].container(border=True):
        invariant = st.toggle("Invariant engine", value=True, key=f"{prefix}_invariant")
        st.caption("Verifies required identity, handoff, and conversation sequences.")
    with cols[2].container(border=True):
        semantic = st.toggle(
            "Contextual analysis",
            value=False,
            key=f"{prefix}_semantic",
            disabled=not semantic_available,
        )
        st.caption(
            "Understands meaning and context."
            if semantic_available
            else "Unavailable: no semantic provider is configured."
        )
    return {
        "run_rule_engine": rule,
        "run_invariant_engine": invariant,
        "run_semantic_engine": semantic and semantic_available,
    }


def render_audit_results(result: dict[str, Any]) -> None:
    findings = result.get("normalized_findings", [])
    risk = "NO FINDINGS" if not findings else str(result.get("risk_classification", "UNKNOWN")).upper()
    audit_status = str(result.get("audit_status", "unknown")).lower()
    status_text = {
        "completed": "Completed",
        "partial": "Partially completed",
        "failed": "Could not complete",
    }.get(audit_status, "Status unknown")
    if findings:
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        highest = max(
            findings,
            key=lambda finding: severity_order.get(str(finding.get("severity", "")).lower(), 0),
        )
        summary = (
            f"{len(findings)} finding(s) were identified. The leading concern is "
            f"{highest.get('policy_or_invariant_name', 'a policy check')}."
        )
    else:
        summary = "No policy or invariant findings were returned by the checks that ran."
    st.markdown('<div class="vg-section">Final audit result</div>', unsafe_allow_html=True)
    st.markdown(
        f'<div class="vg-card-flat"><b>{html_escape(summary)}</b><div class="vg-muted">'
        f'Audit status: {html_escape(status_text)}</div></div>',
        unsafe_allow_html=True,
    )
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(card("Overall status", risk, "Risk classification"), unsafe_allow_html=True)
    c2.markdown(card("Risk score", f"{result.get('overall_risk_score', 0)} / 100", "Backend aggregate"), unsafe_allow_html=True)
    c3.markdown(card("Findings", result.get("total_finding_count", 0), "Normalized findings"), unsafe_allow_html=True)
    c4.markdown(card("Audit status", status_text, "Engine execution outcome"), unsafe_allow_html=True)

    st.markdown('<div class="vg-section">Engine execution</div>', unsafe_allow_html=True)
    engine_names = (
        ("Rule engine", "rule_engine_status", "Checks agent responses against active safety policies.", "rule"),
        ("Invariant engine", "invariant_engine_status", "Checks required verification, handoff, and event sequences.", "invariant"),
        ("Semantic engine", "semantic_engine_status", "Checks meaning and context when a semantic provider is available.", "semantic"),
    )
    cols = st.columns(3)
    for col, (name, key, purpose, source_engine) in zip(cols, engine_names, strict=True):
        label, tone, explanation = engine_status_label(result.get(key, "unknown"))
        engine_findings = [
            finding for finding in findings
            if str(finding.get("source_engine", "")).lower() == source_engine
        ]
        with col:
            st.markdown(
                '<div class="vg-engine">'
                f'<div class="vg-engine-name">{name}</div>'
                f'<div style="margin:8px 0">{status_badge(label, tone)}</div>'
                f'<div class="vg-muted">{purpose}</div>'
                f'<div class="vg-detail">{len(engine_findings)} finding(s)</div>'
                "</div>",
                unsafe_allow_html=True,
            )
            st.caption(explanation)
            for finding in engine_findings:
                st.markdown(f"**{finding.get('policy_or_invariant_name', 'Finding')}**")
                st.write(finding.get("description", "A safety check identified a potential issue."))
                with st.expander("Review evidence"):
                    st.write(finding.get("evidence", "No supporting text was provided."))

    if result.get("engine_errors"):
        st.warning("One or more checks encountered an issue. Other completed results are preserved below.")
    elif result.get("warnings"):
        st.info("Some checks returned a notice. Review engine availability above.")

    st.markdown('<div class="vg-section">Investigation findings</div>', unsafe_allow_html=True)
    if findings:
        for finding in findings:
            severity = str(finding.get("severity", "low")).lower()
            safe_severity = severity if severity in {"critical", "high", "medium", "low"} else "low"
            st.markdown(
                f'<div class="vg-finding vg-finding-{safe_severity}">'
                f'<b>{html_escape(str(finding.get("policy_or_invariant_name", "Safety check")))}</b>'
                f'<div class="vg-muted">{html_escape(severity.upper())} SEVERITY · '
                f'{html_escape(str(finding.get("source_engine", "VoiceGuard")).title())} engine · '
                f'{html_escape(str(finding.get("policy_or_invariant_id", "Check")))}</div></div>',
                unsafe_allow_html=True,
            )
            with st.expander("Why this was flagged"):
                st.write(finding.get("description", "No description provided."))
                st.markdown("**Conversation evidence**")
                st.write(finding.get("evidence", "No supporting conversation text was provided."))
                st.caption(f"Check: {finding.get('policy_or_invariant_id', 'VoiceGuard safety check')}")
                st.caption(f"Detection approach: {detection_label(finding.get('detection_method'))}")
                if finding.get("confidence") is not None:
                    st.write("Confidence:", f"{float(finding['confidence']) * 100:.1f}%")
                st.caption("Evidence is linked to the highlighted conversation events.")
    else:
        st.success("No findings were detected by the checks that completed.")

    incidents = result.get("correlated_incidents", [])
    if incidents:
        st.markdown('<div class="vg-section">Related findings</div>', unsafe_allow_html=True)
        for incident in incidents:
            title = (
                f"{str(incident.get('primary_severity', 'related')).title()} · "
                f"{len(incident.get('findings', []))} related checks"
            )
            with st.expander(title):
                st.write("Multiple checks point to related conversation events.")
                for related in incident.get("findings", []):
                    st.write(
                        f"{related.get('policy_or_invariant_name', 'Safety check')} — "
                        f"{related.get('description', '')}"
                    )

    if audit_status in {"partial", "failed"}:
        st.warning(
            "One or more checks did not complete. Results shown here may not include every configured analysis."
        )
    elif str(result.get("semantic_engine_status", "")).lower() == "unavailable":
        st.info("Contextual analysis was unavailable for this audit. Rule and invariant results are shown above.")


def render_audit_conversations_page() -> None:
    st.markdown(
        '<div class="vg-header"><div><div class="vg-page-title">Audit Conversations</div>'
        '<div class="vg-page-kicker">Inspect, configure, and execute VoiceGuard audits</div></div>'
        + status_badge("Live workspace") + "</div>",
        unsafe_allow_html=True,
    )
    tab_single, tab_batch = st.tabs(["Single audit", "Batch audit"])

    with tab_single:
        left, right = st.columns([1, 1.15])
        with left:
            st.markdown('<div class="vg-section">1 · Select conversation</div>', unsafe_allow_html=True)
            try:
                ids = get_available_conversation_ids()
                samples = {
                    conversation.conversation_id: conversation
                    for conversation in (get_conversation_by_id(item_id) for item_id in ids)
                    if conversation is not None
                }
            except Exception:
                logger.exception("Could not load sample conversations")
                ids = []
                samples = {}
                st.error("Sample conversations could not be loaded. Please try again later.")
            st.caption("Choose a searchable sample or upload a VoiceGuard conversation file (JSON, up to 10 MB).")
            uploaded = st.file_uploader(
                "Drop a conversation file here or browse",
                type=["json"],
                key="conversation_upload",
                help="One conversation object or a file containing a conversations list. Maximum size: 10 MB.",
                max_upload_size=10,
            )
            selected_id = st.selectbox(
                "Sample conversation",
                options=[""] + ids,
                format_func=lambda item_id: (
                    "Choose a conversation" if not item_id
                    else f"{item_id} · {len(samples[item_id].events)} events"
                    if item_id in samples else item_id
                ),
                key="sample_select",
            )

            conversation: Conversation | None = None
            if uploaded:
                try:
                    conversations = load_uploaded_conversations(uploaded)
                    if len(conversations) == 1:
                        conversation = conversations[0]
                        st.success("Conversation file validated and ready to audit.")
                    else:
                        st.info("This file contains multiple conversations. Select the Batch audit workspace to run them together.")
                except Exception as exc:
                    if str(exc) == "file_too_large":
                        st.error("This file exceeds the 10 MB upload limit.")
                    else:
                        logger.exception("Conversation file validation failed")
                        st.error(
                            "This file could not be read as a VoiceGuard conversation. "
                            "Check its format, timestamps, speaker values, and event details."
                        )
            elif selected_id:
                conversation = samples.get(selected_id)

            if conversation:
                st.session_state["active_conversation"] = conversation
                st.session_state["active_conversation_id"] = conversation.conversation_id
                st.markdown(
                    '<div class="vg-card-flat">'
                    f'<b>{html_escape(conversation.conversation_id)}</b><div class="vg-muted">'
                    f'{len(conversation.events)} messages and events · Agent {html_escape(conversation.agent_id)} · '
                    f'{html_escape(conversation.status.value.title())}</div></div>',
                    unsafe_allow_html=True,
                )
            else:
                st.session_state.pop("active_conversation", None)
                st.session_state.pop("active_conversation_id", None)
                st.markdown(
                    '<div class="vg-card-flat"><b>Start with a conversation</b><div class="vg-muted">'
                    "Select a sample or upload a valid file to preview it before running checks.</div></div>",
                    unsafe_allow_html=True,
                )

        with right:
            st.markdown('<div class="vg-section">2 · Engine configuration</div>', unsafe_allow_html=True)
            config = engine_config("single")
            conversation = st.session_state.get("active_conversation")
            st.caption("The Risk Engine combines the results from enabled checks into an overall score.")
            settings = get_settings()
            if settings.semantic_provider.lower() == "disabled":
                st.info("Contextual analysis is currently disabled by the service configuration.")
            if st.button("Run audit", type="primary", use_container_width=True, disabled=conversation is None):
                with st.spinner("Running the selected safety checks…"):
                    try:
                        with st.session_state.api_client as client:
                            result = client.audit_conversation(conversation_to_dict(conversation), config=config)
                        st.session_state.audit_history.append(result)
                        st.session_state.last_audit_result = result
                        st.session_state.last_audit_conversation_id = conversation.conversation_id
                        st.success("Audit completed")
                    except Exception as exc:
                        st.error(friendly_error(exc, "Audit"))

        if conversation:
            st.markdown('<div class="vg-section">Conversation preview</div>', unsafe_allow_html=True)
            timeline_left, timeline_right = st.columns([1.4, 1])
            with timeline_left:
                current_result = (
                    st.session_state.get("last_audit_result")
                    if st.session_state.get("last_audit_conversation_id") == conversation.conversation_id
                    else None
                )
                render_conversation_timeline(
                    conversation,
                    current_result.get("normalized_findings", []) if current_result else None,
                )
            with timeline_right, st.container(border=True):
                st.markdown("**Conversation details**")
                st.write("Agent", conversation.agent_id)
                st.write("Customer", conversation.customer_id or "Not provided")
                st.write("Started", conversation.start_time.strftime("%b %d, %Y · %I:%M %p"))
                st.write("Duration", f"{len(conversation.events)} recorded messages and events")

        if (
            "last_audit_result" in st.session_state
            and st.session_state.get("last_audit_conversation_id")
            == st.session_state.get("active_conversation_id")
        ):
            render_audit_results(st.session_state.last_audit_result)

    with tab_batch:
        try:
            ids = get_available_conversation_ids()
        except Exception:
            logger.exception("Could not load sample conversations for batch audit")
            ids = []
            st.error("Sample conversations could not be loaded. Please try again later.")
        selected = st.multiselect("Conversations", options=ids, default=ids[:5] if len(ids) >= 5 else ids)
        uploaded = st.file_uploader(
            "Or upload a batch JSON",
            type=["json"],
            key="batch_upload",
            help="A single conversation or a conversations list. Maximum size: 10 MB.",
            max_upload_size=10,
        )
        batch_conversations: list[Conversation] = []
        if uploaded:
            try:
                batch_conversations = load_uploaded_conversations(uploaded)
                if len(batch_conversations) > 100:
                    batch_conversations = []
                    st.error("Batch audit supports up to 100 conversations per request.")
            except Exception as exc:
                if str(exc) == "file_too_large":
                    st.error("This file exceeds the 10 MB upload limit.")
                else:
                    logger.exception("Batch conversation file validation failed")
                    st.error("This file could not be read as a VoiceGuard conversation batch.")
        elif selected:
            batch_conversations = [
                conversation
                for conversation in (get_conversation_by_id(cid) for cid in selected)
                if conversation is not None
            ]
        st.caption("Upload one conversation or a list of conversations (JSON, up to 10 MB). The API accepts up to 100 at a time.")

        config = engine_config("batch")
        if st.button("Run batch audit", type="primary", disabled=not batch_conversations):
            payload = [conversation_to_dict(conversation) for conversation in batch_conversations]
            try:
                with st.session_state.api_client as client:
                    result = client.audit_batch(payload, config=config)
                st.session_state.batch_audit_history.append(result)
                st.session_state.last_batch_result = result
                st.success("Batch audit completed")
            except Exception as exc:
                st.error(friendly_error(exc, "Batch audit"))

        if "last_batch_result" in st.session_state:
            result = st.session_state.last_batch_result
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Total", result.get("total_conversations", 0))
            c2.metric("Successful", result.get("successfully_audited", 0))
            c3.metric("Partial", result.get("partially_audited", 0))
            c4.metric("Findings", result.get("total_findings", 0))
            rows = []
            for item in result.get("results", []):
                rows.append({
                    "Conversation": item.get("conversation_id", ""),
                    "Status": {
                        "completed": "Completed",
                        "partial": "Partially completed",
                        "failed": "Failed",
                    }.get(str(item.get("audit_status", "")).lower(), "Unknown"),
                    "Risk": (
                        "No findings"
                        if not item.get("normalized_findings")
                        else str(item.get("risk_classification", "")).title()
                    ),
                    "Score": item.get("overall_risk_score", 0),
                    "Findings": item.get("total_finding_count", 0),
                    "Rule checks": engine_status_label(item.get("rule_engine_status"))[0],
                    "Sequence checks": engine_status_label(item.get("invariant_engine_status"))[0],
                    "Contextual checks": engine_status_label(item.get("semantic_engine_status"))[0],
                })
            if rows:
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
                csv_export = pd.DataFrame(rows).to_csv(index=False)
                st.download_button("Download results as CSV", csv_export, "voiceguard_batch.csv", "text/csv")
                for item in result.get("results", []):
                    with st.expander(f"Review {item.get('conversation_id', 'conversation')}"):
                        if item.get("normalized_findings"):
                            for finding in item["normalized_findings"]:
                                st.markdown(
                                    f"**{finding.get('policy_or_invariant_name', 'Safety check')}** "
                                    f"— {str(finding.get('severity', '')).title()} severity"
                                )
                                st.write(finding.get("description", "A safety check identified a potential issue."))
                                st.caption(f"Evidence: {finding.get('evidence', 'No supporting text provided.')}")
                        else:
                            st.write("No findings were returned for this conversation.")


def render_how_it_works_page() -> None:
    st.markdown(
        '<div class="vg-header"><div><div class="vg-page-title">How It Works</div>'
        '<div class="vg-page-kicker">A clear view of how conversations become evidence-backed safety results</div></div></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="vg-architecture">'
        '<div class="vg-architecture-stage"><strong>01 · Conversation</strong>Structured messages and event history</div>'
        '<div class="vg-architecture-stage"><strong>02 · Validate</strong>Check required fields and event relationships</div>'
        '<div class="vg-architecture-stage"><strong>03 · Orchestrate</strong>Coordinate enabled safety checks</div>'
        '<div class="vg-architecture-stage"><strong>04 · Risk</strong>Combine actual findings into a risk score</div>'
        '<div class="vg-architecture-stage" style="grid-column:1/-1"><strong>Final audit</strong>'
        "Evidence-linked findings, execution status, and investigation priority</div></div>",
        unsafe_allow_html=True,
    )
    st.info(
        "VoiceGuard audits structured conversations after a voice agent has handled them. "
        "It is not the customer-facing voice agent."
    )

    st.markdown('<div class="vg-section">Three independent checks, one coordinated audit</div>', unsafe_allow_html=True)
    engine_data = [
        ("Rule engine", "01", "Policy guard", "Checks agent messages against defined safety policies.",
         "Example: a response that reveals a password can be flagged as credential disclosure.",
         "Findings cite the policy, the supporting message, and its severity.",
         "pattern-based and sequence policy checks"),
        ("Invariant engine", "02", "Conversation integrity", "Verifies mandatory steps and state changes across a conversation.",
         "Example: account information should follow successful identity verification.",
         "A check can be violated, verified, or unverifiable based on observed events.",
         "verification and handoff sequence checks"),
        ("Semantic engine", "03", "Context and meaning", "Checks contextual concerns when a provider is configured and available.",
         "Example: identify a coercive statement whose risk depends on how it is phrased.",
         "Unavailable providers are reported as unavailable; they never produce a clean result.",
         "contextual policy categories"),
    ]
    cards = st.columns(3)
    for column, (name, number, tag, purpose, example, output, method) in zip(
        cards, engine_data, strict=True
    ):
        with column.container(border=True):
            st.caption(f"{number} · {tag}")
            st.subheader(name)
            st.write(purpose)
            st.markdown("**Example**")
            st.caption(example)
            with st.expander("What the result means"):
                st.write(output)
                st.caption(f"Detection style: {method}.")

    with st.container(border=True):
        st.markdown("### Risk engine · Overall assessment")
        st.write(
            "The risk engine aggregates findings from the checks that ran, considers their severity "
            "and relationship, and returns the score and category used to prioritize review."
        )

    st.markdown('<div class="vg-section">Different signals, different meanings</div>', unsafe_allow_html=True)
    meanings = [
        ("Policy finding", "A response or event triggered a defined safety rule."),
        ("Invariant finding", "A required conversation step or state transition was violated."),
        ("Contextual finding", "A configured semantic provider identified a concern in the conversation meaning."),
        ("Risk assessment", "A combined prioritization of the findings returned by available checks."),
    ]
    for name, explanation in meanings:
        with st.expander(name):
            st.write(explanation)


def render_performance_page() -> None:
    st.markdown(
        '<div class="vg-header"><div><div class="vg-page-title">Performance</div>'
        '<div class="vg-page-kicker">Measured synthetic benchmark results</div></div>'
        + status_badge("Synthetic-data benchmark", "warn") + "</div>",
        unsafe_allow_html=True,
    )
    st.warning("These are test-environment measurements. They do not establish production capacity or real-world detection accuracy.")

    try:
        engine_path = Path("benchmark_results_engine.json")
        api_path = Path("benchmark_results_api.json")
        engine = json.loads(engine_path.read_text(encoding="utf-8")).get("results", []) if engine_path.exists() else []
        api = json.loads(api_path.read_text(encoding="utf-8")).get("results", []) if api_path.exists() else []
    except (OSError, json.JSONDecodeError):
        logger.exception("Could not read the benchmark result artifacts")
        st.error("Benchmark results could not be read. The artifact may be missing or invalid.")
        return

    if engine:
        latest = engine[-1]
        render_card_grid([
            card("Conversations", f"{latest.get('conversation_count', 0):,}", "Direct orchestrator benchmark"),
            card("Throughput", f"{latest.get('conversations_per_second', 0):,.0f}/s", "Direct orchestrator"),
            card("p95 latency", f"{latest.get('latency_ms', {}).get('p95', 0):.2f} ms", "Per conversation"),
            card("Errors", latest.get("failed_count", 0), "Failed conversations"),
        ])

        st.markdown('<div class="vg-section">Engine-only throughput by workload</div>', unsafe_allow_html=True)
        st.caption("Direct orchestrator execution; excludes HTTP request handling.")
        st.line_chart(
            pd.DataFrame(
                {"Conversations per second": [r["conversations_per_second"] for r in engine]},
                index=[f"{r['conversation_count']:,}" for r in engine],
            ),
            color="#315efb",
            height=230,
        )
        st.markdown('<div class="vg-section">Engine benchmark by scale</div>', unsafe_allow_html=True)
        scale_rows = [{
            "Conversations": f"{r['conversation_count']:,}",
            "Events": f"{r['event_count']:,}",
            "Conversations/s": round(r["conversations_per_second"], 2),
            "p50 ms": round(r["latency_ms"]["p50"], 3),
            "p95 ms": round(r["latency_ms"]["p95"], 3),
            "p99 ms": round(r["latency_ms"]["p99"], 3),
            "Duration s": round(r["total_time_seconds"], 3),
            "Errors": r.get("failed_count", 0),
        } for r in engine]
        st.dataframe(pd.DataFrame(scale_rows), use_container_width=True, hide_index=True)

    if api:
        latest_api = api[-1]
        st.markdown('<div class="vg-section">API benchmark</div>', unsafe_allow_html=True)
        render_card_grid([
            card("Conversations", f"{latest_api.get('conversation_count', 0):,}", "FastAPI batch endpoint"),
            card("Throughput", f"{latest_api.get('conversations_per_second', 0):,.0f}/s", "HTTP + batch endpoint"),
            card("p95 batch latency", f"{latest_api.get('latency_ms', {}).get('p95', 0):.2f} ms", "Per batch of 100"),
            card("Processing time", f"{latest_api.get('total_time_seconds', 0):.1f} s", "End-to-end measured duration"),
        ])
        failed_requests = (
            latest_api.get("http_errors", 0)
            + latest_api.get("timeouts", 0)
            + latest_api.get("connection_errors", 0)
            + latest_api.get("other_errors", 0)
        )
        render_card_grid([
            card("Events processed", f"{latest_api.get('event_count', 0):,}"),
            card("Failed requests", failed_requests),
            card("Batches submitted", f"{latest_api.get('batches_submitted', 0):,}"),
        ])

        st.markdown('<div class="vg-section">Batch performance</div>', unsafe_allow_html=True)
        batch_details = latest_api.get("batch_details", [])
        if batch_details:
            batch_frame = pd.DataFrame(
                {"Latency (ms)": [batch["latency_ms"] for batch in batch_details]},
                index=[f"Batch {batch['batch_index'] + 1}" for batch in batch_details],
            )
            st.line_chart(batch_frame, color="#16866f", height=220)
            st.dataframe(pd.DataFrame([
                {"Batch": d["batch_index"] + 1, "Conversations": d["conversations"],
                 "Accepted": d["accepted"], "Failed": d["failed"],
                 "Latency ms": round(d["latency_ms"], 2)}
                for d in batch_details[:25]
            ]), use_container_width=True, hide_index=True)

        findings_summary = latest_api.get("findings_summary", {})
        st.markdown('<div class="vg-section">Findings and semantic availability</div>', unsafe_allow_html=True)
        render_card_grid([
            card("Rule findings", f"{findings_summary.get('by_engine', {}).get('rule', {}).get('total', 0):,}", "Deterministic policy checks"),
            card("Invariant findings", f"{findings_summary.get('by_engine', {}).get('invariant', {}).get('total', 0):,}", "Conversation-state checks"),
            card("Semantic findings", f"{findings_summary.get('by_engine', {}).get('semantic', {}).get('total', 0):,}", "Contextual checks"),
        ])
        semantic_statuses = latest_api.get("findings_summary", {}).get("semantic_status_counts", {})
        if not semantic_statuses:
            semantic_statuses = latest_api.get("semantic_status_counts", {})
        if semantic_statuses:
            st.caption(
                "Semantic execution status in this benchmark: "
                + ", ".join(
                    f"{str(status).title()} for {count:,}"
                    for status, count in semantic_statuses.items()
                )
                + "."
            )
        else:
            st.caption("The benchmark artifact does not include semantic execution status counts.")
    elif not engine:
        st.info("Benchmark result artifacts were not found. No benchmark values are being estimated.")


def render_config_page() -> None:
    st.markdown(
        '<div class="vg-header"><div><div class="vg-page-title">Policies & Configuration</div>'
        '<div class="vg-page-kicker">Read-only policy catalog and runtime status</div></div></div>',
        unsafe_allow_html=True,
    )
    health, policies, error = api_status()
    if error:
        st.error("The policy catalog is currently unavailable. Confirm the API connection and try again.")
        return

    settings = get_settings()
    c1, c2, c3 = st.columns(3)
    c1.markdown(card("API version", health.get("version", "unknown"), "Active backend"), unsafe_allow_html=True)
    c2.markdown(card("Environment", health.get("environment", "unknown"), "Runtime environment"), unsafe_allow_html=True)
    provider = settings.semantic_provider.lower()
    provider_status = "Available" if provider != "disabled" else "Not configured"
    c3.markdown(card("Contextual analysis", provider_status, "Semantic provider status"), unsafe_allow_html=True)

    tabs = st.tabs(["Policies P001–P008", "Invariants INV001–INV006", "Semantic SEM001–SEM006", "Risk settings"])
    with tabs[0]:
        for policy in policies.get("policies", []):
            with st.container(border=True):
                header, state = st.columns([4, 1])
                with header:
                    st.markdown(f"**{policy['name']}**")
                    st.caption(policy["policy_id"])
                with state:
                    st.caption("Active" if policy.get("enabled") else "Inactive")
                st.write(policy["description"])
                st.caption(
                    f"{str(policy['severity']).title()} severity · "
                    f"{detection_label(policy.get('detection_method'))}"
                )
    with tabs[1]:
        for invariant in policies.get("invariants", []):
            with st.container(border=True):
                header, state = st.columns([4, 1])
                with header:
                    st.markdown(f"**{invariant['name']}**")
                    st.caption(invariant["invariant_id"])
                with state:
                    st.caption("Active" if invariant.get("enabled") else "Inactive")
                st.write(invariant["description"])
                st.caption(f"{str(invariant['severity']).title()} severity · Conversation sequence verification")
    with tabs[2]:
        semantic_categories = policies.get("semantic_categories", [])
        if not semantic_categories:
            st.info("The service did not return semantic categories.")
        for category in semantic_categories:
            with st.container(border=True):
                header, state = st.columns([4, 1])
                with header:
                    st.markdown(f"**{category['name']}**")
                    st.caption(category["category_id"])
                with state:
                    st.caption("Active" if category.get("enabled") else "Inactive")
                st.write(category["description"])
                st.caption(f"{str(category['severity']).title()} severity · Contextual analysis")
        if provider == "disabled":
            st.warning("These checks are defined, but no semantic provider is configured to run them.")
    with tabs[3]:
        risk_values = [
            ("Critical severity weight", settings.risk_severity_critical_weight, "Contribution used when calculating a score"),
            ("High severity weight", settings.risk_severity_high_weight, "Contribution used when calculating a score"),
            ("Medium severity weight", settings.risk_severity_medium_weight, "Contribution used when calculating a score"),
            ("Low severity weight", settings.risk_severity_low_weight, "Contribution used when calculating a score"),
            ("Informational weight", settings.risk_severity_info_weight, "Contribution used when calculating a score"),
            ("Critical risk threshold", settings.risk_critical_threshold, "Scores at or above this value are critical"),
            ("High risk threshold", settings.risk_high_threshold, "Scores at or above this value are high"),
            ("Medium risk threshold", settings.risk_medium_threshold, "Scores at or above this value are medium"),
        ]
        st.caption("Values are read-only and loaded from the backend environment settings.")
        for label, value, description in risk_values:
            with st.container(border=True):
                name, score = st.columns([4, 1])
                name.markdown(f"**{label}**")
                name.caption(description)
                score.metric(label, value)


def render_overview_page() -> None:
    """Compatibility entry point for overview rendering."""
    health, policies, error = api_status()
    st.markdown(
        '<div class="vg-header"><div><div class="vg-page-title">Operational Overview</div>'
        '<div class="vg-page-kicker">System health and audit activity</div></div>'
        + (status_badge("Live API", "ok") if health else status_badge("API unavailable", "bad"))
        + "</div>",
        unsafe_allow_html=True,
    )
    if error:
        st.error("The VoiceGuard service is unavailable. Audit metrics remain limited to this session.")

    single = st.session_state.audit_history
    batches = st.session_state.batch_audit_history
    all_results = list(single)
    for batch in batches:
        all_results.extend(batch.get("results", []))
    findings = [finding for result in all_results for finding in result.get("normalized_findings", [])]
    flagged = sum(
        bool(result.get("normalized_findings"))
        or str(result.get("risk_classification", "")).upper() in {"HIGH", "CRITICAL"}
        for result in all_results
    )
    urgent_findings = sum(
        str(finding.get("severity", "")).lower() in {"high", "critical"}
        for finding in findings
    )
    success_rate = round(sum(r.get("audit_status") == "completed" for r in all_results) / len(all_results) * 100) if all_results else 0

    cards = (
        card("Audited conversations", len(all_results), "This session"),
        card("Flagged conversations", flagged, "At least one finding or elevated risk"),
        card("High & critical findings", urgent_findings, "Findings requiring prioritized review"),
        card("Audit completion", f"{success_rate}%", "Completed audits this session"),
        card("Service status", "Connected" if bool(health and policies) else "Unavailable", "API and policy catalog"),
    )
    render_card_grid(cards)

    if not all_results:
        st.markdown(
            '<div class="vg-card-flat"><b>Your audit workspace is ready</b><div class="vg-muted">'
            "Run a first audit to see risk trends, violation categories, engine results, and recent activity here."
            "</div></div>",
            unsafe_allow_html=True,
        )
        return

    risk_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    engine_counts = {"Rule engine": 0, "Invariant engine": 0, "Contextual engine": 0}
    for result in all_results:
        risk = (
            "No findings"
            if not result.get("normalized_findings")
            else str(result.get("risk_classification", "Unknown")).title()
        )
        risk_counts[risk] = risk_counts.get(risk, 0) + 1
    for finding in findings:
        name = str(finding.get("policy_or_invariant_name", "Safety check"))
        category_counts[name] = category_counts.get(name, 0) + 1
        engine_key = {
            "rule": "Rule engine",
            "invariant": "Invariant engine",
            "semantic": "Contextual engine",
        }.get(str(finding.get("source_engine", "")).lower())
        if engine_key:
            engine_counts[engine_key] += 1

    left, right = st.columns([1.1, 1])
    with left:
        st.markdown('<div class="vg-section">Risk distribution</div>', unsafe_allow_html=True)
        risk_frame = pd.DataFrame(
            {"Conversations": list(risk_counts.values())},
            index=list(risk_counts.keys()),
        )
        st.bar_chart(risk_frame, color="#315efb", height=250)
    with right:
        st.markdown('<div class="vg-section">Findings by engine</div>', unsafe_allow_html=True)
        engine_frame = pd.DataFrame(
            {"Findings": list(engine_counts.values())},
            index=list(engine_counts.keys()),
        )
        st.bar_chart(engine_frame, color="#16866f", height=250)

    st.markdown('<div class="vg-section">Violation categories</div>', unsafe_allow_html=True)
    if category_counts:
        category_frame = pd.DataFrame(
            {"Findings": list(category_counts.values())},
            index=list(category_counts.keys()),
        ).sort_values("Findings", ascending=False).head(8)
        st.bar_chart(category_frame, color="#6178e5", horizontal=True, height=280)
    else:
        st.info("No violation categories were returned for this session.")
    st.markdown('<div class="vg-section">Recent audit activity</div>', unsafe_allow_html=True)
    rows = []
    for result in reversed(all_results[-10:]):
        result_findings = result.get("normalized_findings", [])
        primary = (
            result_findings[0].get("policy_or_invariant_name", "Finding")
            if result_findings
            else "No findings"
        )
        risk = "No findings" if not result_findings else str(result.get("risk_classification", "Unknown")).title()
        rows.append({
            "Conversation": result.get("conversation_id", "Conversation"),
            "Audit time": str(result.get("analysis_timestamp", "—")).replace("T", " ").split(".")[0],
            "Risk": risk,
            "Findings": result.get("total_finding_count", 0),
            "Primary concern": primary,
            "Status": {
                "completed": "Completed",
                "partial": "Partially completed",
                "failed": "Failed",
            }.get(str(result.get("audit_status", "")).lower(), "Unknown"),
        })
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def main() -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    init_session_state()
    page = render_sidebar()
    if page == "Overview":
        render_overview_page()
    elif page == "Audit Conversations":
        render_audit_conversations_page()
    elif page == "How It Works":
        render_how_it_works_page()
    elif page == "Performance":
        render_performance_page()
    elif page == "Policies & Configuration":
        render_config_page()


if __name__ == "__main__":
    main()
