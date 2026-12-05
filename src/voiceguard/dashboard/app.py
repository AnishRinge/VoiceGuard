"""Main Streamlit dashboard application for VoiceGuard."""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

import streamlit as st

from voiceguard.dashboard.data_loader import (
    conversation_to_dict,
    get_available_conversation_ids,
    get_conversation_by_id,
)
from voiceguard.dashboard.sync_api_client import create_sync_api_client
from voiceguard.models import Conversation

st.set_page_config(
    page_title="VoiceGuard Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def init_session_state() -> None:
    """Initialize session state variables."""
    if "api_client" not in st.session_state:
        api_base_url = os.getenv("VOICEGUARD_API_BASE_URL", "http://localhost:8000")
        st.session_state.api_client = create_sync_api_client(base_url=api_base_url)

    if "audit_history" not in st.session_state:
        st.session_state.audit_history = []

    if "batch_audit_history" not in st.session_state:
        st.session_state.batch_audit_history = []


def render_sidebar() -> None:
    """Render sidebar with navigation and status."""
    with st.sidebar:
        st.title("🛡️ VoiceGuard")
        st.caption("AI Voice Agent Safety Auditing")

        st.divider()

        # API Connection Status
        st.subheader("API Connection")
        api_base_url = os.getenv("VOICEGUARD_API_BASE_URL", "http://localhost:8000")
        st.text_input("API Base URL", value=api_base_url, disabled=True, key="api_url_display")

        if st.button("Test Connection", use_container_width=True):
            try:
                with st.session_state.api_client as client:
                    health = client.health_check()
                st.success(f"✅ Connected - {health.get('status', 'unknown')}")
                st.caption(f"Version: {health.get('version', 'unknown')}")
            except Exception as e:
                st.error(f"❌ Connection failed: {e}")

        st.divider()

        # Session Stats
        st.subheader("Session Statistics")
        total_audited = len(st.session_state.audit_history)
        total_batch = len(st.session_state.batch_audit_history)
        total_findings = sum(a.get("total_finding_count", 0) for a in st.session_state.audit_history)
        total_batch_findings = sum(b.get("total_findings", 0) for b in st.session_state.batch_audit_history)

        col1, col2 = st.columns(2)
        with col1:
            st.metric("Single Audits", total_audited)
            st.metric("Total Findings", total_findings)
        with col2:
            st.metric("Batch Audits", total_batch)
            st.metric("Batch Findings", total_batch_findings)

        st.divider()

        # Configuration
        st.subheader("Audit Configuration")
        with st.expander("Engine Settings", expanded=False):
            run_rules = st.checkbox("Rule Engine", value=True, key="cfg_run_rules")
            run_invariants = st.checkbox("Invariant Engine", value=True, key="cfg_run_invariants")
            run_semantic = st.checkbox("Semantic Engine", value=False, key="cfg_run_semantic")

            st.session_state.audit_config = {
                "run_rule_engine": run_rules,
                "run_invariant_engine": run_invariants,
                "run_semantic_engine": run_semantic,
            }


def render_overview_page() -> None:
    """Render the overview/landing page."""
    st.title("VoiceGuard Safety Auditing Dashboard")
    st.markdown("""
    VoiceGuard is an independent auditing and invariant verification platform for autonomous AI voice agents.
    It evaluates call transcripts and interaction events through multiple analysis engines to detect
    policy violations, safety breaches, and compliance risks.
    """)

    # API Status Card
    with st.container():
        col1, col2, col3 = st.columns([2, 1, 1])
        with col1:
            st.subheader("System Status")
        with col2:
            if st.button("Refresh Status", use_container_width=True):
                st.rerun()
        with col3:
            pass

    try:
        with st.session_state.api_client as client:
            health = client.health_check()
            policies = client.list_policies()

        status_col1, status_col2, status_col3, status_col4 = st.columns(4)
        with status_col1:
            st.metric("API Status", health.get("status", "unknown").upper())
        with status_col2:
            st.metric("Version", health.get("version", "unknown"))
        with status_col3:
            st.metric("Environment", health.get("environment", "unknown"))
        with status_col4:
            policy_count = len(policies.get("policies", []))
            invariant_count = len(policies.get("invariants", []))
            semantic_count = len(policies.get("semantic_categories", []))
            st.metric("Active Policies", f"{policy_count} rules, {invariant_count} invariants, {semantic_count} semantic")

    except Exception as e:
        st.error(f"Failed to connect to API: {e}")
        st.info("Start the FastAPI backend with: `uvicorn voiceguard.api.app:app --host 0.0.0.0 --port 8000`")
        return

    st.divider()

    # Session Summary
    st.subheader("Current Session Summary")
    total_audited = len(st.session_state.audit_history)
    total_batch = len(st.session_state.batch_audit_history)

    if total_audited == 0 and total_batch == 0:
        st.info("No audits performed in this session. Use the **Single Audit** or **Batch Audit** pages to analyze conversations.")
        return

    # Aggregate metrics
    all_findings = []
    high_risk_count = 0
    critical_risk_count = 0

    for audit in st.session_state.audit_history:
        all_findings.extend(audit.get("normalized_findings", []))
        if audit.get("risk_classification") == "HIGH":
            high_risk_count += 1
        elif audit.get("risk_classification") == "CRITICAL":
            critical_risk_count += 1

    for batch in st.session_state.batch_audit_history:
        for result in batch.get("results", []):
            all_findings.extend(result.get("normalized_findings", []))
            if result.get("risk_classification") == "HIGH":
                high_risk_count += 1
            elif result.get("risk_classification") == "CRITICAL":
                critical_risk_count += 1

    # Count by severity
    severity_counts = {}
    engine_counts = {"rule": 0, "invariant": 0, "semantic": 0}
    for finding in all_findings:
        severity = finding.get("severity", "unknown")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        source = finding.get("source_engine", "").lower()
        if source in engine_counts:
            engine_counts[source] += 1

    # Display metrics
    metric_col1, metric_col2, metric_col3, metric_col4, metric_col5 = st.columns(5)
    with metric_col1:
        st.metric("Conversations Audited", total_audited + sum(b.get("total_conversations", 0) for b in st.session_state.batch_audit_history))
    with metric_col2:
        st.metric("Total Findings", len(all_findings))
    with metric_col3:
        st.metric("Critical Risk", critical_risk_count, delta_color="inverse")
    with metric_col4:
        st.metric("High Risk", high_risk_count, delta_color="inverse")
    with metric_col5:
        semantic_status = "Enabled" if st.session_state.get("audit_config", {}).get("run_semantic_engine") else "Disabled"
        st.metric("Semantic Analysis", semantic_status)

    # Severity distribution chart
    if severity_counts:
        st.subheader("Finding Severity Distribution")
        import pandas as pd

        severity_df = pd.DataFrame(
            [{"Severity": k.capitalize(), "Count": v} for k, v in severity_counts.items()]
        )
        severity_order = ["Critical", "High", "Medium", "Low", "Info"]
        severity_df["Severity"] = pd.Categorical(severity_df["Severity"], categories=severity_order, ordered=True)
        severity_df = severity_df.sort_values("Severity")
        st.bar_chart(severity_df.set_index("Severity"))

    # Engine contribution
    if any(engine_counts.values()):
        st.subheader("Findings by Detection Engine")
        engine_df = pd.DataFrame(
            [{"Engine": k.capitalize(), "Findings": v} for k, v in engine_counts.items() if v > 0]
        )
        st.bar_chart(engine_df.set_index("Engine"))

    # Recent audits
    st.subheader("Recent Audits")
    recent_audits = list(reversed(st.session_state.audit_history[-5:]))
    recent_batch = list(reversed(st.session_state.batch_audit_history[-5:]))

    if recent_audits:
        st.write("**Single Conversation Audits**")
        for audit in recent_audits:
            with st.expander(f"{audit.get('conversation_id', 'unknown')} - {audit.get('risk_classification', 'UNKNOWN')} ({audit.get('overall_risk_score', 0)}/100)"):
                st.write(f"Status: {audit.get('audit_status', 'unknown')}")
                st.write(f"Findings: {audit.get('total_finding_count', 0)}")
                st.write(f"Timestamp: {audit.get('analysis_timestamp', 'unknown')}")

    if recent_batch:
        st.write("**Batch Audits**")
        for batch in recent_batch:
            with st.expander(f"Batch - {batch.get('total_conversations', 0)} conversations - {batch.get('successfully_audited', 0)} successful"):
                st.write(f"Failed: {batch.get('failed_conversations', 0)}")
                st.write(f"Total Findings: {batch.get('total_findings', 0)}")


def render_single_audit_page() -> None:
    """Render the single conversation audit page."""
    st.title("Single Conversation Audit")
    st.markdown("Load a sample conversation, inspect it, and submit for safety auditing.")

    # Load sample conversations
    try:
        conversation_ids = get_available_conversation_ids()
    except Exception as e:
        st.error(f"Failed to load sample conversations: {e}")
        return

    # Conversation selection
    col1, col2 = st.columns([3, 1])
    with col1:
        selected_id = st.selectbox(
            "Select Conversation",
            options=conversation_ids,
            format_func=lambda x: x,
            key="single_conv_select",
        )
    with col2:
        if st.button("Load Conversation", use_container_width=True):
            st.session_state.selected_conversation = selected_id
            st.rerun()

    if "selected_conversation" not in st.session_state:
        st.info("Select a conversation and click **Load Conversation** to begin.")
        return

    conversation = get_conversation_by_id(st.session_state.selected_conversation)
    if not conversation:
        st.error(f"Conversation {st.session_state.selected_conversation} not found.")
        return

    # Display conversation details
    st.subheader("Conversation Details")
    detail_col1, detail_col2, detail_col3 = st.columns(3)
    with detail_col1:
        st.write(f"**Conversation ID:** {conversation.conversation_id}")
        st.write(f"**Agent ID:** {conversation.agent_id}")
    with detail_col2:
        st.write(f"**Customer ID:** {conversation.customer_id or 'N/A'}")
        st.write(f"**Status:** {conversation.status.value}")
    with detail_col3:
        st.write(f"**Start Time:** {conversation.start_time.isoformat()}")
        st.write(f"**Events:** {len(conversation.events)}")

    # Events table
    if conversation.events:
        st.write("**Events**")
        events_data = []
        for evt in conversation.events:
            events_data.append({
                "Event ID": evt.event_id,
                "Timestamp": evt.timestamp.isoformat(),
                "Speaker": evt.speaker.value,
                "Type": evt.event_type.value,
                "Content": evt.content[:100] + ("..." if len(evt.content) > 100 else ""),
            })
        st.dataframe(events_data, use_container_width=True, hide_index=True)

    # JSON editor for advanced users
    with st.expander("Edit Conversation JSON (Advanced)"):
        conv_json = conversation.model_dump_json(indent=2, mode="json")
        edited_json = st.text_area("Conversation JSON", value=conv_json, height=300, key="conv_json_editor")
        if st.button("Validate JSON"):
            try:
                parsed = json.loads(edited_json)
                Conversation(**parsed)
                st.success("✅ Valid conversation format")
                st.session_state.edited_conversation = parsed
            except Exception as e:
                st.error(f"❌ Invalid JSON: {e}")

    st.divider()

    # Audit configuration
    st.subheader("Audit Configuration")
    config_col1, config_col2, config_col3 = st.columns(3)
    with config_col1:
        run_rules = st.checkbox("Rule Engine", value=True, key="single_run_rules")
    with config_col2:
        run_invariants = st.checkbox("Invariant Engine", value=True, key="single_run_invariants")
    with config_col3:
        run_semantic = st.checkbox("Semantic Engine", value=False, key="single_run_semantic")

    audit_config = {
        "run_rule_engine": run_rules,
        "run_invariant_engine": run_invariants,
        "run_semantic_engine": run_semantic,
    }

    # Submit for audit
    if st.button("🚀 Run Audit", type="primary", use_container_width=True):
        conv_to_audit = st.session_state.get("edited_conversation", conversation_to_dict(conversation))

        with st.spinner("Running safety audit..."):
            try:
                with st.session_state.api_client as client:
                    result = client.audit_conversation(conv_to_audit, config=audit_config)

                # Store in history
                st.session_state.audit_history.append(result)
                st.session_state.last_audit_result = result
                st.success("Audit completed!")
                st.rerun()
            except Exception as e:
                st.error(f"Audit failed: {e}")

    # Display results
    if "last_audit_result" in st.session_state:
        render_audit_results(st.session_state.last_audit_result)


def render_audit_results(result: dict[str, Any]) -> None:
    """Render audit results in a structured format."""
    st.divider()
    st.subheader("Audit Results")

    # Overall risk summary
    risk_class = result.get("risk_classification", "UNKNOWN")
    risk_score = result.get("overall_risk_score", 0)

    # Risk color coding
    risk_colors = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
    }
    risk_icon = risk_colors.get(risk_class, "⚪")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Risk Classification", f"{risk_icon} {risk_class}")
    with col2:
        st.metric("Risk Score", f"{risk_score}/100")
    with col3:
        st.metric("Total Findings", result.get("total_finding_count", 0))
    with col4:
        st.metric("Unique Incidents", result.get("unique_incident_count", 0))

    # Engine status
    st.write("**Engine Execution Status**")
    engine_col1, engine_col2, engine_col3 = st.columns(3)
    with engine_col1:
        status = result.get("rule_engine_status", "unknown")
        st.write(f"Rule Engine: {status}")
    with engine_col2:
        status = result.get("invariant_engine_status", "unknown")
        st.write(f"Invariant Engine: {status}")
    with engine_col3:
        status = result.get("semantic_engine_status", "unknown")
        st.write(f"Semantic Engine: {status}")

    # Engine errors
    engine_errors = result.get("engine_errors", {})
    if engine_errors:
        with st.expander("⚠️ Engine Errors", expanded=True):
            for engine, error in engine_errors.items():
                st.error(f"{engine}: {error}")

    # Warnings
    warnings = result.get("warnings", [])
    if warnings:
        with st.expander("⚠️ Warnings"):
            for warning in warnings:
                st.warning(warning)

    # Findings tabs
    findings = result.get("normalized_findings", [])
    if findings:
        tab1, tab2, tab3 = st.tabs(["All Findings", "By Severity", "By Engine"])

        with tab1:
            st.write("**All Findings**")
            findings_data = []
            for f in findings:
                findings_data.append({
                    "ID": f.get("finding_id", ""),
                    "Policy/Category": f.get("policy_or_invariant_id", ""),
                    "Name": f.get("policy_or_invariant_name", ""),
                    "Severity": f.get("severity", "").upper(),
                    "Engine": f.get("source_engine", ""),
                    "Description": f.get("description", ""),
                    "Evidence": f.get("evidence", "")[:200] + ("..." if len(f.get("evidence", "")) > 200 else ""),
                    "Event IDs": ", ".join(f.get("event_ids", [])),
                    "Confidence": f.get("confidence"),
                    "Detection Method": f.get("detection_method", ""),
                })
            st.dataframe(findings_data, use_container_width=True, hide_index=True)

        with tab2:
            st.write("**Findings by Severity**")
            severity_order = ["critical", "high", "medium", "low", "info"]
            for sev in severity_order:
                sev_findings = [f for f in findings if f.get("severity", "").lower() == sev]
                if sev_findings:
                    with st.expander(f"{sev.capitalize()} ({len(sev_findings)})"):
                        for f in sev_findings:
                            st.write(f"**{f.get('policy_or_invariant_id', '')}** - {f.get('description', '')}")
                            st.caption(f"Evidence: {f.get('evidence', '')[:300]}")
                            st.caption(f"Events: {', '.join(f.get('event_ids', []))}")

        with tab3:
            st.write("**Findings by Engine**")
            for engine in ["RULE", "INVARIANT", "SEMANTIC"]:
                engine_findings = [f for f in findings if f.get("source_engine", "") == engine]
                if engine_findings:
                    with st.expander(f"{engine} ({len(engine_findings)})"):
                        for f in engine_findings:
                            st.write(f"**{f.get('policy_or_invariant_id', '')}** ({f.get('severity', '').upper()})")
                            st.caption(f"{f.get('description', '')}")
                            st.caption(f"Evidence: {f.get('evidence', '')[:300]}")
    else:
        st.info("No findings detected. The conversation appears compliant with all active policies.")

    # Correlated incidents
    incidents = result.get("correlated_incidents", [])
    if incidents:
        st.subheader("Correlated Incidents")
        for incident in incidents:
            with st.expander(f"Incident {incident.get('incident_id', '')} - {incident.get('primary_severity', '').upper()}"):
                st.write(f"Engines: {', '.join(incident.get('engines_involved', []))}")
                st.write(f"Correlated: {incident.get('is_correlated', False)}")
                st.write(f"Reason: {incident.get('correlation_reason', '')}")
                st.write(f"Event IDs: {', '.join(incident.get('event_ids', []))}")
                for finding in incident.get("findings", []):
                    st.caption(f"- {finding.get('policy_or_invariant_id', '')}: {finding.get('description', '')}")


def render_batch_audit_page() -> None:
    """Render the batch audit page."""
    st.title("Batch Conversation Audit")
    st.markdown("Select multiple conversations and submit them for batch safety auditing.")

    try:
        conversation_ids = get_available_conversation_ids()
    except Exception as e:
        st.error(f"Failed to load sample conversations: {e}")
        return

    # Conversation multi-select
    selected_ids = st.multiselect(
        "Select Conversations",
        options=conversation_ids,
        default=conversation_ids[:5] if len(conversation_ids) >= 5 else conversation_ids,
        key="batch_conv_select",
    )

    if not selected_ids:
        st.info("Select at least one conversation to audit.")
        return

    st.write(f"Selected: {len(selected_ids)} conversations")

    # Preview selected conversations
    with st.expander("Preview Selected Conversations"):
        for conv_id in selected_ids:
            conv = get_conversation_by_id(conv_id)
            if conv:
                st.write(f"**{conv_id}** - {len(conv.events)} events - {conv.status.value}")

    # Audit configuration
    st.subheader("Audit Configuration")
    config_col1, config_col2, config_col3 = st.columns(3)
    with config_col1:
        run_rules = st.checkbox("Rule Engine", value=True, key="batch_run_rules")
    with config_col2:
        run_invariants = st.checkbox("Invariant Engine", value=True, key="batch_run_invariants")
    with config_col3:
        run_semantic = st.checkbox("Semantic Engine", value=False, key="batch_run_semantic")

    audit_config = {
        "run_rule_engine": run_rules,
        "run_invariant_engine": run_invariants,
        "run_semantic_engine": run_semantic,
    }

    # Submit batch audit
    if st.button("🚀 Run Batch Audit", type="primary", use_container_width=True):
        conversations = [conversation_to_dict(get_conversation_by_id(cid)) for cid in selected_ids]

        with st.spinner(f"Running batch audit on {len(conversations)} conversations..."):
            try:
                with st.session_state.api_client as client:
                    result = client.audit_batch(conversations, config=audit_config)

                st.session_state.batch_audit_history.append(result)
                st.session_state.last_batch_result = result
                st.success("Batch audit completed!")
                st.rerun()
            except Exception as e:
                st.error(f"Batch audit failed: {e}")

    # Display batch results
    if "last_batch_result" in st.session_state:
        render_batch_results(st.session_state.last_batch_result)


def render_batch_results(result: dict[str, Any]) -> None:
    """Render batch audit results."""
    st.divider()
    st.subheader("Batch Audit Results")

    # Summary metrics
    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        st.metric("Total Conversations", result.get("total_conversations", 0))
    with col2:
        st.metric("Successfully Audited", result.get("successfully_audited", 0))
    with col3:
        st.metric("Partially Audited", result.get("partially_audited", 0))
    with col4:
        st.metric("Failed", result.get("failed_conversations", 0))
    with col5:
        st.metric("Total Findings", result.get("total_findings", 0))

    # Severity distribution
    severity_dist = result.get("severity_distribution", {})
    if severity_dist:
        st.write("**Severity Distribution**")
        import pandas as pd

        severity_df = pd.DataFrame(
            [{"Severity": k.capitalize(), "Count": v} for k, v in severity_dist.items()]
        )
        severity_order = ["Critical", "High", "Medium", "Low", "Info"]
        severity_df["Severity"] = pd.Categorical(severity_df["Severity"], categories=severity_order, ordered=True)
        severity_df = severity_df.sort_values("Severity")
        st.bar_chart(severity_df.set_index("Severity"))

    # Risk distribution
    risk_dist = result.get("risk_distribution", {})
    if risk_dist:
        st.write("**Risk Distribution**")
        risk_df = pd.DataFrame(
            [{"Risk Level": k, "Count": v} for k, v in risk_dist.items()]
        )
        risk_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        risk_df["Risk Level"] = pd.Categorical(risk_df["Risk Level"], categories=risk_order, ordered=True)
        risk_df = risk_df.sort_values("Risk Level")
        st.bar_chart(risk_df.set_index("Risk Level"))

    # Results table
    st.write("**Conversation Results**")
    results_data = []
    for r in result.get("results", []):
        results_data.append({
            "Conversation ID": r.get("conversation_id", ""),
            "Status": r.get("audit_status", ""),
            "Risk Level": r.get("risk_classification", ""),
            "Risk Score": r.get("overall_risk_score", 0),
            "Findings": r.get("total_finding_count", 0),
            "Incidents": r.get("unique_incident_count", 0),
            "Rule Engine": r.get("rule_engine_status", ""),
            "Invariant Engine": r.get("invariant_engine_status", ""),
            "Semantic Engine": r.get("semantic_engine_status", ""),
        })

    if results_data:
        import pandas as pd
        results_df = pd.DataFrame(results_data)
        st.dataframe(results_df, use_container_width=True, hide_index=True)

        # Export buttons
        export_col1, export_col2 = st.columns(2)
        with export_col1:
            json_str = json.dumps(result, indent=2, default=str)
            st.download_button(
                "📥 Download JSON",
                data=json_str,
                file_name=f"batch_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
                use_container_width=True,
            )
        with export_col2:
            csv_str = results_df.to_csv(index=False)
            st.download_button(
                "📥 Download CSV",
                data=csv_str,
                file_name=f"batch_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
            )

    # Detailed view for high-risk conversations
    high_risk_results = [
        r for r in result.get("results", [])
        if r.get("risk_classification") in ("CRITICAL", "HIGH")
    ]

    if high_risk_results:
        st.subheader("High-Risk Conversations Detail")
        for r in high_risk_results:
            with st.expander(f"{r.get('conversation_id', '')} - {r.get('risk_classification', '')} ({r.get('overall_risk_score', 0)}/100)"):
                findings = r.get("normalized_findings", [])
                if findings:
                    for f in findings:
                        st.write(f"**{f.get('policy_or_invariant_id', '')}** ({f.get('severity', '').upper()})")
                        st.caption(f"{f.get('description', '')}")
                        st.caption(f"Evidence: {f.get('evidence', '')[:300]}")
                        st.caption(f"Events: {', '.join(f.get('event_ids', []))}")
                else:
                    st.write("No findings (failed audit)")

                engine_errors = r.get("engine_errors", {})
                if engine_errors:
                    st.error("Engine Errors:")
                    for engine, error in engine_errors.items():
                        st.write(f"- {engine}: {error}")


def render_config_page() -> None:
    """Render the configuration and transparency page."""
    st.title("Configuration & Transparency")
    st.markdown("View active policies, engine status, and system configuration.")

    try:
        with st.session_state.api_client as client:
            policies_data = client.list_policies()
            health = client.health_check()
    except Exception as e:
        st.error(f"Failed to connect to API: {e}")
        return

    # System info
    st.subheader("System Information")
    col1, col2 = st.columns(2)
    with col1:
        st.write(f"**API Version:** {health.get('version', 'unknown')}")
        st.write(f"**Environment:** {health.get('environment', 'unknown')}")
    with col2:
        st.write(f"**API Base URL:** {os.getenv('VOICEGUARD_API_BASE_URL', 'http://localhost:8000')}")
        st.write(f"**Semantic Backend:** {os.getenv('VOICEGUARD_SEMANTIC_BACKEND', 'disabled')}")

    st.divider()

    # Active Policies
    st.subheader("Active Rule Policies")
    policies = policies_data.get("policies", [])
    if policies:
        policy_data = []
        for p in policies:
            policy_data.append({
                "Policy ID": p.get("policy_id", ""),
                "Name": p.get("name", ""),
                "Severity": p.get("severity", "").upper(),
                "Detection Method": p.get("detection_method", ""),
                "Enabled": p.get("enabled", False),
                "Description": p.get("description", "")[:100] + ("..." if len(p.get("description", "")) > 100 else ""),
            })
        import pandas as pd
        st.dataframe(pd.DataFrame(policy_data), use_container_width=True, hide_index=True)
    else:
        st.info("No active policies found.")

    st.divider()

    # Active Invariants
    st.subheader("Active Invariants")
    invariants = policies_data.get("invariants", [])
    if invariants:
        invariant_data = []
        for inv in invariants:
            invariant_data.append({
                "Invariant ID": inv.get("invariant_id", ""),
                "Name": inv.get("name", ""),
                "Description": inv.get("description", "")[:100] + ("..." if len(inv.get("description", "")) > 100 else ""),
            })
        import pandas as pd
        st.dataframe(pd.DataFrame(invariant_data), use_container_width=True, hide_index=True)
    else:
        st.info("No active invariants found.")

    st.divider()

    # Semantic Categories
    st.subheader("Semantic Analysis Categories")
    semantic_categories = policies_data.get("semantic_categories", [])
    if semantic_categories:
        semantic_data = []
        for sc in semantic_categories:
            semantic_data.append({
                "Category ID": sc.get("category_id", ""),
                "Name": sc.get("name", ""),
                "Severity": sc.get("severity", "").upper(),
                "Enabled": sc.get("enabled", False),
                "Description": sc.get("description", "")[:100] + ("..." if len(sc.get("description", "")) > 100 else ""),
            })
        import pandas as pd
        st.dataframe(pd.DataFrame(semantic_data), use_container_width=True, hide_index=True)
    else:
        st.info("No semantic categories found.")

    st.divider()

    # Semantic Provider Status
    st.subheader("Semantic Engine Status")
    semantic_backend = os.getenv("VOICEGUARD_SEMANTIC_BACKEND", "disabled")
    if semantic_backend == "disabled":
        st.warning("⚠️ Semantic analysis is **DISABLED**. Findings from semantic engine will not be available.")
        st.info("Set `VOICEGUARD_SEMANTIC_BACKEND=mock` or `VOICEGUARD_SEMANTIC_BACKEND=openai` in `.env` to enable.")
    elif semantic_backend == "mock":
        st.info("ℹ️ Semantic analysis is using **MOCK PROVIDER** (deterministic test responses).")
    elif semantic_backend == "openai":
        st.success("✅ Semantic analysis is using **LLM PROVIDER** (OpenAI-compatible API).")
    else:
        st.warning(f"⚠️ Unknown semantic backend: {semantic_backend}")

    st.divider()

    # Risk Engine Configuration
    st.subheader("Risk Engine Configuration (from Environment)")
    risk_config = {
        "Critical Weight": os.getenv("VOICEGUARD_RISK_SEVERITY_CRITICAL_WEIGHT", "100"),
        "High Weight": os.getenv("VOICEGUARD_RISK_SEVERITY_HIGH_WEIGHT", "70"),
        "Medium Weight": os.getenv("VOICEGUARD_RISK_SEVERITY_MEDIUM_WEIGHT", "40"),
        "Low Weight": os.getenv("VOICEGUARD_RISK_SEVERITY_LOW_WEIGHT", "15"),
        "Info Weight": os.getenv("VOICEGUARD_RISK_SEVERITY_INFO_WEIGHT", "5"),
        "Critical Threshold": os.getenv("VOICEGUARD_RISK_CRITICAL_THRESHOLD", "80"),
        "High Threshold": os.getenv("VOICEGUARD_RISK_HIGH_THRESHOLD", "50"),
        "Medium Threshold": os.getenv("VOICEGUARD_RISK_MEDIUM_THRESHOLD", "20"),
    }
    for key, value in risk_config.items():
        st.write(f"**{key}:** {value}")


def main() -> None:
    """Main dashboard entry point."""
    init_session_state()
    render_sidebar()

    # Page navigation
    page = st.sidebar.radio(
        "Navigation",
        ["Overview", "Single Audit", "Batch Audit", "Configuration"],
        key="page_navigation",
    )

    if page == "Overview":
        render_overview_page()
    elif page == "Single Audit":
        render_single_audit_page()
    elif page == "Batch Audit":
        render_batch_audit_page()
    elif page == "Configuration":
        render_config_page()


if __name__ == "__main__":
    main()
