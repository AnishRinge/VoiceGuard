"""FastAPI application entry point for VoiceGuard."""

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from voiceguard import __version__
from voiceguard.config import get_settings
from voiceguard.core import EngineConfig, EngineOrchestrator, create_orchestrator
from voiceguard.ingestion import create_ingestion_engine
from voiceguard.models import (
    DEFAULT_INVARIANTS as DefaultInvariantSet,
)
from voiceguard.models import (
    DEFAULT_POLICIES as DefaultPolicySet,
)
from voiceguard.models import (
    DEFAULT_SEMANTIC_CATEGORIES as DefaultSemanticCategorySet,
)
from voiceguard.models import (
    AuditOrchestrationResult,
    AuditRequest,
    AuditResponse,
    BatchAuditOrchestrationResult,
    BatchAuditRequest,
    BatchAuditResponse,
    ErrorResponse,
    HealthResponse,
    PolicyListResponse,
)

orchestrator: EngineOrchestrator | None = None
ingestion_engine = create_ingestion_engine()


def get_orchestrator() -> EngineOrchestrator:
    """Get the global orchestrator instance."""
    global orchestrator
    if orchestrator is None:
        orchestrator = create_orchestrator()
    return orchestrator


def build_engine_config(config: dict[str, Any] | None) -> EngineConfig:
    """Build engine config from request parameters."""
    if not config:
        return EngineConfig()

    return EngineConfig(
        run_rule_engine=config.get("run_rule_engine", True),
        run_invariant_engine=config.get("run_invariant_engine", True),
        run_semantic_engine=config.get("run_semantic_engine", True),
        rule_engine_policy_set=config.get("rule_engine_policy_set"),
        invariant_engine_invariant_set=config.get("invariant_engine_invariant_set"),
        semantic_engine_category_set=config.get("semantic_engine_category_set"),
        semantic_provider=config.get("semantic_provider"),
        severity_weights=config.get("severity_weights"),
        risk_thresholds=config.get("risk_thresholds"),
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    global orchestrator
    orchestrator = create_orchestrator()
    yield
    if orchestrator:
        await orchestrator.close()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title="VoiceGuard API",
        version=__version__,
        description="Auditing and invariant verification API for AI voice agents.",
        lifespan=lifespan,
    )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        """Handle request validation errors."""
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=ErrorResponse(
                error="ValidationError",
                message="Invalid request body",
                details=jsonable_encoder({"errors": exc.errors()}),
            ).model_dump(),
        )

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        """Handle HTTP exceptions."""
        # Handle both string and dict detail formats
        if isinstance(exc.detail, dict):
            message = exc.detail.get("message", "HTTP error")
            details = {k: v for k, v in exc.detail.items() if k != "message"}
        else:
            message = str(exc.detail)
            details = getattr(exc, "details", None)

        # Ensure details are JSON serializable
        if details is not None:
            details = jsonable_encoder(details)

        return JSONResponse(
            status_code=exc.status_code,
            content=ErrorResponse(
                error=exc.__class__.__name__,
                message=message,
                details=details,
            ).model_dump(),
        )

    @application.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        """Handle unexpected internal errors."""
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=ErrorResponse(
                error="InternalServerError",
                message="An unexpected error occurred",
                details=None,
            ).model_dump(),
        )

    @application.get("/health", tags=["system"], response_model=HealthResponse)
    async def health_check() -> HealthResponse:
        """Return service health and active environment metadata."""
        return HealthResponse(
            status="ok",
            version=__version__,
            environment=settings.env,
        )

    @application.get("/api/v1/policies", tags=["policies"], response_model=PolicyListResponse)
    async def list_policies() -> PolicyListResponse:
        """Return enabled policy, invariant, and semantic category definitions."""
        return PolicyListResponse(
            policies=DefaultPolicySet.get_enabled(),
            invariants=DefaultInvariantSet.get_enabled(),
            semantic_categories=DefaultSemanticCategorySet.get_enabled(),
        )

    @application.post("/api/v1/audit", tags=["audit"], response_model=AuditResponse)
    async def audit_conversation(request: AuditRequest) -> AuditResponse:
        """Audit a single conversation."""
        # Ingest and validate
        ingestion_result = ingestion_engine.ingest_single(request.conversation.model_dump())

        if ingestion_result.stats.rejected > 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "message": "Conversation validation failed",
                    "errors": ingestion_result.rejected_conversations,
                },
            )

        if ingestion_result.stats.duplicates > 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": "Duplicate conversation ID",
                    "duplicate_ids": ingestion_result.duplicate_conversation_ids,
                },
            )

        if ingestion_result.stats.accepted == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No valid conversations in request",
            )

        conversation = ingestion_result.accepted_conversations[0]

        # Build engine config
        engine_config = build_engine_config(request.config)

        # Create a new orchestrator with the config for this request
        request_orchestrator = create_orchestrator(engine_config)

        try:
            result = await request_orchestrator.audit_conversation(conversation)
        finally:
            await request_orchestrator.close()

        return AuditResponse(
            conversation_id=result.conversation_id,
            audit_status=result.audit_status,
            normalized_findings=result.normalized_findings,
            correlated_incidents=result.correlated_incidents,
            total_finding_count=result.total_finding_count,
            unique_incident_count=result.unique_incident_count,
            severity_distribution=result.severity_distribution,
            overall_risk_score=result.overall_risk_score,
            risk_classification=result.risk_classification,
            rule_engine_status=result.rule_engine_status,
            invariant_engine_status=result.invariant_engine_status,
            semantic_engine_status=result.semantic_engine_status,
            engine_errors=result.engine_errors,
            warnings=result.warnings,
            analysis_timestamp=result.analysis_timestamp,
        )

    @application.post("/api/v1/audit/batch", tags=["audit"], response_model=BatchAuditResponse)
    async def audit_batch(request: BatchAuditRequest) -> BatchAuditResponse:
        """Audit a batch of conversations."""
        # Validate batch size
        max_batch_size = 100
        if len(request.conversations) > max_batch_size:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail={
                    "message": "Batch size exceeds maximum allowed (100)",
                    "max_batch_size": max_batch_size,
                    "received": len(request.conversations),
                },
            )

        # Ingest all conversations
        ingestion_results = []
        accepted_conversations = []
        failed_results: list[AuditOrchestrationResult] = []

        for _idx, conv in enumerate(request.conversations):
            result = ingestion_engine.ingest_single(conv.model_dump())
            ingestion_results.append(result)

            if result.stats.accepted > 0:
                accepted_conversations.append(result.accepted_conversations[0])
            elif result.stats.rejected > 0:
                # Create failed result for rejected conversation
                rejected = result.rejected_conversations[0] if result.rejected_conversations else {}
                error_msgs = []
                if rejected.get("errors"):
                    error_msgs = [f"{e.get('field', '')}: {e.get('message', '')}" for e in rejected["errors"]]
                failed_results.append(
                    AuditOrchestrationResult(
                        conversation_id=conv.conversation_id,
                        audit_status="failed",
                        engine_errors={"ingestion": "Conversation validation failed"},
                        warnings=error_msgs if error_msgs else ["Unknown validation error"],
                    )
                )
            elif result.stats.duplicates > 0:
                # Create failed result for duplicate conversation
                failed_results.append(
                    AuditOrchestrationResult(
                        conversation_id=conv.conversation_id,
                        audit_status="failed",
                        engine_errors={"ingestion": "Duplicate conversation ID"},
                        warnings=[f"Duplicate IDs: {result.duplicate_conversation_ids}"],
                    )
                )

        # Build batch result
        batch_result = BatchAuditOrchestrationResult()

        # Add failed results first
        for failed in failed_results:
            batch_result.add_result(failed)

        # Audit accepted conversations if any
        if accepted_conversations:
            engine_config = build_engine_config(request.config)
            request_orchestrator = create_orchestrator(engine_config)

            try:
                accepted_batch_result = await request_orchestrator.audit_batch(accepted_conversations)
            finally:
                await request_orchestrator.close()

            # Merge accepted results into batch result
            for accepted_result in accepted_batch_result.results:
                batch_result.add_result(accepted_result)

        return BatchAuditResponse.from_orchestration_result(batch_result)

    return application


app = create_app()
