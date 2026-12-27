# -*- coding: utf-8 -*-
"""
redteam_web.api
===============
FastAPI REST + SSE backend for GlobalBan Red Team Attack Console.
Binds strictly to 127.0.0.1 (via desktop launcher) and enforces per-session
token authentication via X-GlobalBan-Token header or gb_token cookie.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import queue
import secrets
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from attack_simulator.service import RedTeamConsoleService

STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_NAME = "gb_token"


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------
class CampaignStartRequest(BaseModel):
    target_ip: str | None = None
    cooldown: float | None = Field(default=None, ge=0.5, le=60.0)
    approved: bool | None = None
    step_ids: list[str] | None = None


class SingleTechniqueRequest(BaseModel):
    step_id: str
    target_ip: str | None = None
    approved: bool | None = None
    dry_run: bool = False


class ForwarderStartRequest(BaseModel):
    target_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    token: str | None = None
    active_response: bool | None = None
    interval: float = Field(default=2.5, ge=0.5, le=60.0)
    lookback: int = Field(default=12, ge=1, le=300)
    evtx_path: str | None = None


class TestConnectionRequest(BaseModel):
    target_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    token: str | None = None


class PushXmlRequest(BaseModel):
    xml_events: list[str] | None = None
    record_index: int | None = None
    target_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    token: str | None = None


class EvaluationRunRequest(BaseModel):
    scenarios: list[str] | None = None
    campaigns_per_scenario: int = Field(default=5, ge=0, le=500)
    benign_count: int = Field(default=150, ge=0, le=20000)
    fp_noise_count: int = Field(default=20, ge=0, le=1000)
    seed: int = Field(default=42, ge=1, le=999999)
    evaluate_ueba: bool = True
    evaluate_lolbin: bool = True


class XmlInspectRequest(BaseModel):
    index: int | None = None
    raw_xml: str | None = None


class AtomicRunRequest(BaseModel):
    case_id: str
    technique_id: str
    test_numbers: list[int] | None = None
    approved: bool = False


class SettingsUpdateRequest(BaseModel):
    target_ip: str | None = None
    ingest_port: int | None = None
    https_port: int | None = None
    ingest_token: str | None = None
    active_response: bool | None = None
    export_evtx: bool | None = None
    cooldown: float | None = None
    approved: bool | None = None
    language: str | None = None


# ---------------------------------------------------------------------------
# FastAPI App Factory
# ---------------------------------------------------------------------------
def create_app(
    service: RedTeamConsoleService | None = None,
    session_token: str | None = None,
) -> FastAPI:
    svc = service or RedTeamConsoleService()
    token = session_token or secrets.token_urlsafe(24)

    app = FastAPI(
        title="GlobalBan Red Team Attack Console API",
        version="3.0.0",
        docs_url=None,
        redoc_url=None,
    )
    app.state.service = svc
    app.state.session_token = token

    def _is_valid_token(candidate: str | None) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate.strip(), token)

    async def require_auth(request: Request) -> None:
        header_tok = request.headers.get("X-GlobalBan-Token")
        cookie_tok = request.cookies.get(COOKIE_NAME)
        query_tok = request.query_params.get("token")
        if (
            _is_valid_token(header_tok)
            or _is_valid_token(cookie_tok)
            or _is_valid_token(query_tok)
        ):
            return
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid session token (X-GlobalBan-Token / gb_token).",
        )

    @app.get("/", response_class=HTMLResponse)
    async def serve_index(request: Request, token_param: str | None = Query(default=None, alias="token")) -> Response:
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=404, detail="Frontend assets missing")
        html = index_file.read_text(encoding="utf-8")
        resp = HTMLResponse(content=html, headers={"Cache-Control": "no-store"})
        if _is_valid_token(token_param):
            resp.set_cookie(
                key=COOKIE_NAME,
                value=token,
                httponly=True,
                samesite="lax",
                path="/",
            )
        return resp

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "globalban-redteam-console",
            "auth_required": True,
        }

    @app.get("/api/overview", dependencies=[Depends(require_auth)])
    async def overview() -> dict[str, Any]:
        return svc.get_overview()

    @app.get("/api/techniques", dependencies=[Depends(require_auth)])
    async def techniques() -> dict[str, Any]:
        return svc.list_techniques()

    @app.post("/api/campaign/start", dependencies=[Depends(require_auth)])
    async def campaign_start(body: CampaignStartRequest) -> dict[str, Any]:
        try:
            return svc.start_campaign(
                target_ip=body.target_ip,
                cooldown=body.cooldown,
                approved=body.approved,
                step_ids=body.step_ids,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/campaign/stop", dependencies=[Depends(require_auth)])
    async def campaign_stop() -> dict[str, Any]:
        return svc.stop_campaign()

    @app.post("/api/campaign/single", dependencies=[Depends(require_auth)])
    async def campaign_single(body: SingleTechniqueRequest) -> dict[str, Any]:
        try:
            return svc.run_single_technique(
                body.step_id,
                target_ip=body.target_ip,
                approved=body.approved,
                dry_run=body.dry_run,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/campaign/reset", dependencies=[Depends(require_auth)])
    async def campaign_reset() -> dict[str, Any]:
        return svc.reset_technique_statuses()

    @app.post("/api/forwarder/start", dependencies=[Depends(require_auth)])
    async def forwarder_start(body: ForwarderStartRequest) -> dict[str, Any]:
        try:
            return svc.start_forwarder(
                target_ip=body.target_ip,
                port=body.port,
                token=body.token,
                active_response=body.active_response,
                interval=body.interval,
                lookback=body.lookback,
                evtx_path=body.evtx_path,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/forwarder/stop", dependencies=[Depends(require_auth)])
    async def forwarder_stop() -> dict[str, Any]:
        return svc.stop_forwarder()

    @app.post("/api/forwarder/test-connection", dependencies=[Depends(require_auth)])
    async def forwarder_test_connection(body: TestConnectionRequest) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(
                svc.test_blue_connection,
                target_ip=body.target_ip,
                port=body.port,
                token=body.token,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/forwarder/push-xml", dependencies=[Depends(require_auth)])
    async def forwarder_push_xml(body: PushXmlRequest) -> dict[str, Any]:
        try:
            events = list(body.xml_events or [])
            if not events and body.record_index is not None:
                inspected = svc.inspect_xml_record(index=body.record_index)
                events = [inspected["xml"]]
            return await asyncio.to_thread(
                svc.push_xml_to_blue,
                events,
                target_ip=body.target_ip,
                port=body.port,
                token=body.token,
            )
        except (ValueError, IndexError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Blue Team ingest failed: {exc}") from exc

    @app.get("/api/evaluation/summary", dependencies=[Depends(require_auth)])
    async def evaluation_summary() -> dict[str, Any]:
        return svc.get_evaluation_summary()

    @app.post("/api/evaluation/run", dependencies=[Depends(require_auth)])
    async def evaluation_run(body: EvaluationRunRequest) -> dict[str, Any]:
        return await asyncio.to_thread(
            svc.generate_and_evaluate,
            scenarios=body.scenarios,
            campaigns_per_scenario=body.campaigns_per_scenario,
            benign_count=body.benign_count,
            fp_noise_count=body.fp_noise_count,
            seed=body.seed,
            evaluate_ueba=body.evaluate_ueba,
            evaluate_lolbin=body.evaluate_lolbin,
        )

    @app.post("/api/evaluation/bridge", dependencies=[Depends(require_auth)])
    async def evaluation_bridge() -> dict[str, Any]:
        return await asyncio.to_thread(svc.run_bridge_evaluate)

    @app.post("/api/dataset/generate", dependencies=[Depends(require_auth)])
    async def dataset_generate(body: EvaluationRunRequest) -> dict[str, Any]:
        return await asyncio.to_thread(
            svc.generate_and_evaluate,
            scenarios=body.scenarios,
            campaigns_per_scenario=body.campaigns_per_scenario,
            benign_count=body.benign_count,
            fp_noise_count=body.fp_noise_count,
            seed=body.seed,
            evaluate_ueba=body.evaluate_ueba,
            evaluate_lolbin=body.evaluate_lolbin,
        )

    @app.post("/api/dataset/export", dependencies=[Depends(require_auth)])
    async def dataset_export() -> dict[str, Any]:
        if not svc.last_records:
            await asyncio.to_thread(svc.generate_and_evaluate)
        return {
            "xml_path": str(svc.last_xml_path) if svc.last_xml_path else None,
            "jsonl_path": str(svc.last_jsonl_path) if svc.last_jsonl_path else None,
            "total_records": len(svc.last_records),
        }

    @app.get("/api/dataset/records", dependencies=[Depends(require_auth)])
    async def dataset_records(
        event_id: str | None = Query(default=None),
        only_malicious: bool = Query(default=False),
        search: str = Query(default=""),
        limit: int = Query(default=250, ge=1, le=1000),
    ) -> dict[str, Any]:
        return svc.list_xml_records(
            event_id=event_id,
            only_malicious=only_malicious,
            search=search,
            limit=limit,
        )

    @app.post("/api/xml/inspect", dependencies=[Depends(require_auth)])
    async def xml_inspect(body: XmlInspectRequest) -> dict[str, Any]:
        try:
            return svc.inspect_xml_record(index=body.index, raw_xml=body.raw_xml)
        except (ValueError, IndexError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/atomic/list", dependencies=[Depends(require_auth)])
    async def atomic_list() -> dict[str, Any]:
        return svc.list_atomic_and_handoff()

    @app.post("/api/atomic/run", dependencies=[Depends(require_auth)])
    async def atomic_run(body: AtomicRunRequest) -> dict[str, Any]:
        try:
            return svc.run_atomic_test(
                case_id=body.case_id,
                technique_id=body.technique_id,
                test_numbers=body.test_numbers,
                approved=body.approved,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/atomic/preflight", dependencies=[Depends(require_auth)])
    async def atomic_preflight() -> dict[str, Any]:
        try:
            return await asyncio.to_thread(svc.run_preflight)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/atomic/validate-handoff", dependencies=[Depends(require_auth)])
    async def atomic_validate_handoff() -> dict[str, Any]:
        try:
            res = await asyncio.to_thread(svc.run_validate_handoff)
            res["summary"] = svc.list_atomic_and_handoff()
            return res
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/atomic/export-handoff", dependencies=[Depends(require_auth)])
    async def atomic_export_handoff() -> dict[str, Any]:
        try:
            res = await asyncio.to_thread(svc.run_export_blue_handoff)
            res["summary"] = svc.list_atomic_and_handoff()
            return res
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/logs", dependencies=[Depends(require_auth)])
    async def get_logs(limit: int = Query(default=300, ge=1, le=1500)) -> dict[str, Any]:
        return {"logs": svc.get_logs(limit)}

    @app.post("/api/logs/clear", dependencies=[Depends(require_auth)])
    async def clear_logs() -> dict[str, Any]:
        svc.clear_logs()
        return {"cleared": True}

    @app.get("/api/settings", dependencies=[Depends(require_auth)])
    async def get_settings() -> dict[str, Any]:
        return svc.get_settings()

    @app.post("/api/settings", dependencies=[Depends(require_auth)])
    async def post_settings(body: SettingsUpdateRequest) -> dict[str, Any]:
        try:
            return svc.update_settings(body.model_dump(exclude_none=True))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/stream", dependencies=[Depends(require_auth)])
    async def stream_events(request: Request) -> StreamingResponse:
        q = svc.subscribe()

        async def _event_gen():
            try:
                init_payload = json.dumps(
                    {"type": "hello", "data": svc.get_overview()},
                    ensure_ascii=False,
                )
                yield f"event: hello\ndata: {init_payload}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.to_thread(q.get, timeout=1.0)
                        data_json = json.dumps(msg, ensure_ascii=False)
                        yield f"event: {msg['type']}\ndata: {data_json}\n\n"
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                svc.unsubscribe(q)

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return app
