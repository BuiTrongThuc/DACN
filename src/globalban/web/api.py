"""FastAPI + SSE backend for the GlobalBan Enterprise Security Console."""

from __future__ import annotations

import asyncio
import hmac
import html
import json
import queue
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from globalban.console.service import GlobalBanConsoleService

DEFAULT_STATIC_DIR = Path(__file__).resolve().parent / "static"


class LiveModePayload(BaseModel):
    enabled: bool


class LanguagePayload(BaseModel):
    language: str


class ThemePayload(BaseModel):
    theme: str


class ResetWorkspacePayload(BaseModel):
    clear_audit: bool = True


class AISettingsPayload(BaseModel):
    enabled: bool = True
    model: str = ""
    base_url: str = ""


class ConfigPathPayload(BaseModel):
    path: str


class IpActionPayload(BaseModel):
    ip: str
    live: bool | None = None
    ttl_seconds: int = Field(default=0, ge=0, le=86400)


class UnblockAllPayload(BaseModel):
    live: bool | None = None


class ProxyStartPayload(BaseModel):
    bind_host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    upstream: str = "http://localhost:11434/v1"


class CopilotAskPayload(BaseModel):
    question: str


class CopilotFeedbackPayload(BaseModel):
    query: str
    answer: str
    rating: str
    intent: str = ""
    model_used: str = ""


def _extract_token(request: Request) -> str:
    header_token = (request.headers.get("X-GlobalBan-Token") or "").strip()
    if header_token:
        return header_token
    cookie_token = (request.cookies.get("gb_token") or "").strip()
    if cookie_token:
        return cookie_token
    query_token = (request.query_params.get("token") or "").strip()
    return query_token


def _inject_token_meta(index_html: str, token: str) -> str:
    escaped = html.escape(token, quote=True)
    meta_tag = f'<meta name="gb-token" content="{escaped}">'
    if '<meta name="gb-token"' in index_html:
        import re

        return re.sub(r'<meta\s+name="gb-token"\s+content="[^"]*"\s*/?>', meta_tag, index_html, count=1)
    if "</head>" in index_html:
        return index_html.replace("</head>", f"  {meta_tag}\n</head>", 1)
    return f"{meta_tag}\n{index_html}"


def create_web_app(
    service: GlobalBanConsoleService,
    *,
    auth_token: str = "",
    static_dir: Path | None = None,
) -> FastAPI:
    """Create the FastAPI application wired to ``GlobalBanConsoleService``."""

    resolved_static = static_dir or DEFAULT_STATIC_DIR
    app = FastAPI(title="GlobalBan Enterprise Security Console", docs_url=None, redoc_url=None)

    def verify_api_token(request: Request) -> None:
        if not auth_token:
            return
        provided = _extract_token(request)
        if not provided or not hmac.compare_digest(provided, auth_token):
            raise HTTPException(status_code=401, detail="Invalid or missing session token")

    @app.get("/", response_class=HTMLResponse)
    def serve_index(request: Request) -> Response:
        if auth_token:
            provided = _extract_token(request)
            if not provided or not hmac.compare_digest(provided, auth_token):
                return JSONResponse({"detail": "Invalid or missing session token"}, status_code=401)
        index_path = resolved_static / "index.html"
        if not index_path.exists():
            body = _inject_token_meta(
                "<!doctype html><html><head><title>GlobalBan</title></head>"
                "<body><h1>GlobalBan Console UI assets not found</h1></body></html>",
                auth_token,
            )
            response = HTMLResponse(body)
        else:
            raw_html = index_path.read_text(encoding="utf-8")
            response = HTMLResponse(_inject_token_meta(raw_html, auth_token))
        if auth_token:
            response.set_cookie(
                key="gb_token",
                value=auth_token,
                httponly=True,
                samesite="lax",
            )
        return response

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "globalban-console"}

    @app.get("/api/overview", dependencies=[Depends(verify_api_token)])
    def overview() -> dict[str, Any]:
        return service.get_snapshot()

    @app.post("/api/monitor/start", dependencies=[Depends(verify_api_token)])
    def start_monitor() -> dict[str, Any]:
        try:
            return service.start_monitor()
        except (OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/monitor/stop", dependencies=[Depends(verify_api_token)])
    def stop_monitor() -> dict[str, Any]:
        return service.stop_monitor()

    @app.post("/api/monitor/clear-logs", dependencies=[Depends(verify_api_token)])
    def clear_monitor_logs() -> dict[str, Any]:
        return service.clear_monitor_logs()

    @app.post("/api/workspace/reset", dependencies=[Depends(verify_api_token)])
    def reset_workspace(payload: ResetWorkspacePayload | None = None) -> dict[str, Any]:
        clear_audit = True if payload is None else bool(payload.clear_audit)
        return service.reset_workspace(clear_audit=clear_audit)

    @app.post("/api/config/live-mode", dependencies=[Depends(verify_api_token)])
    def set_live_mode(payload: LiveModePayload) -> dict[str, Any]:
        return service.set_live_mode(payload.enabled)

    @app.post("/api/config/language", dependencies=[Depends(verify_api_token)])
    def set_language(payload: LanguagePayload) -> dict[str, Any]:
        try:
            return service.set_language(payload.language)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/config/theme", dependencies=[Depends(verify_api_token)])
    def set_theme(payload: ThemePayload) -> dict[str, Any]:
        return service.set_theme(payload.theme)

    @app.post("/api/config/ai", dependencies=[Depends(verify_api_token)])
    def save_ai_settings(payload: AISettingsPayload) -> dict[str, Any]:
        try:
            return service.save_ai_settings(
                enabled=payload.enabled,
                model=payload.model,
                base_url=payload.base_url,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/config/path", dependencies=[Depends(verify_api_token)])
    def set_config_path(payload: ConfigPathPayload) -> dict[str, Any]:
        try:
            return service.set_config_path(payload.path)
        except (OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/live/alerts", dependencies=[Depends(verify_api_token)])
    def live_alerts(
        limit: int = Query(default=150, ge=1, le=1000),
        severity: str = Query(default=""),
        query: str = Query(default=""),
    ) -> dict[str, Any]:
        return service.get_live_alerts(limit=limit, severity=severity, query=query)

    @app.post("/api/live/start", dependencies=[Depends(verify_api_token)])
    def start_live_monitor() -> dict[str, Any]:
        try:
            return service.start_live_monitor()
        except (OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/live/stop", dependencies=[Depends(verify_api_token)])
    def stop_live_monitor() -> dict[str, Any]:
        return service.stop_live_monitor()

    @app.get("/api/prevention", dependencies=[Depends(verify_api_token)])
    def prevention_data(
        mode: str = Query(default=""),
        action: str = Query(default=""),
        query: str = Query(default=""),
    ) -> dict[str, Any]:
        return service.get_prevention_data(mode=mode, action=action, query=query)

    @app.post("/api/prevention/firewall-check", dependencies=[Depends(verify_api_token)])
    def firewall_check() -> dict[str, Any]:
        return service.check_windows_firewall()

    @app.post("/api/prevention/rollback", dependencies=[Depends(verify_api_token)])
    def prevention_rollback(payload: IpActionPayload) -> dict[str, Any]:
        try:
            return service.approve_rollback_ip(payload.ip, live=payload.live)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/prevention/unblock-all", dependencies=[Depends(verify_api_token)])
    def prevention_unblock_all(payload: UnblockAllPayload | None = None) -> dict[str, Any]:
        live_flag = payload.live if payload is not None else None
        return service.unblock_all_firewall_rules(live=live_flag)

    @app.get("/api/audit", dependencies=[Depends(verify_api_token)])
    def audit_records(limit: int = Query(default=300, ge=1, le=2000)) -> dict[str, Any]:
        return service.get_audit_records(limit=limit)

    @app.post("/api/audit/verify", dependencies=[Depends(verify_api_token)])
    def audit_verify() -> dict[str, Any]:
        return service.verify_audit_chain()

    @app.post("/api/audit/approve-block", dependencies=[Depends(verify_api_token)])
    def audit_approve_block(payload: IpActionPayload) -> dict[str, Any]:
        try:
            return service.approve_block_ip(
                payload.ip, live=payload.live, ttl_seconds=payload.ttl_seconds
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/audit/rollback", dependencies=[Depends(verify_api_token)])
    def audit_rollback(payload: IpActionPayload) -> dict[str, Any]:
        try:
            return service.approve_rollback_ip(payload.ip, live=payload.live)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/telemetry", dependencies=[Depends(verify_api_token)])
    def telemetry_data() -> dict[str, Any]:
        return service.get_telemetry_data()

    @app.get("/api/benchmark", dependencies=[Depends(verify_api_token)])
    def benchmark_summary() -> dict[str, Any]:
        return service.get_benchmark_summary()

    @app.post("/api/benchmark/run", dependencies=[Depends(verify_api_token)])
    async def benchmark_run() -> dict[str, Any]:
        return await asyncio.to_thread(service.run_benchmark)

    @app.get("/api/proxy", dependencies=[Depends(verify_api_token)])
    def proxy_status() -> dict[str, Any]:
        return service.get_proxy_status()

    @app.post("/api/proxy/start", dependencies=[Depends(verify_api_token)])
    def proxy_start(payload: ProxyStartPayload) -> dict[str, Any]:
        try:
            return service.start_proxy(payload.bind_host, payload.port, payload.upstream)
        except (OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/proxy/stop", dependencies=[Depends(verify_api_token)])
    def proxy_stop() -> dict[str, Any]:
        return service.stop_proxy()

    @app.post("/api/proxy/route-ai", dependencies=[Depends(verify_api_token)])
    def proxy_route_ai() -> dict[str, Any]:
        try:
            return service.route_ai_via_proxy()
        except (OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/copilot/ask", dependencies=[Depends(verify_api_token)])
    def copilot_ask(payload: CopilotAskPayload) -> dict[str, Any]:
        try:
            return service.ask_copilot(payload.question)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/copilot/clear", dependencies=[Depends(verify_api_token)])
    def copilot_clear() -> dict[str, Any]:
        return service.clear_copilot()

    @app.post("/api/copilot/feedback", dependencies=[Depends(verify_api_token)])
    def copilot_feedback(payload: CopilotFeedbackPayload) -> dict[str, Any]:
        return service.submit_copilot_feedback(
            query=payload.query,
            answer=payload.answer,
            rating=payload.rating,
            intent=payload.intent,
            model_used=payload.model_used,
        )

    @app.get("/api/stream", dependencies=[Depends(verify_api_token)])
    async def stream_events(request: Request) -> StreamingResponse:
        sub_queue: queue.Queue[dict[str, Any]] = service.subscribe_events()

        def _format_sse(event_name: str, data: Any) -> str:
            encoded = json.dumps(data, ensure_ascii=False, default=str)
            return f"event: {event_name}\ndata: {encoded}\n\n"

        async def event_generator() -> AsyncIterator[str]:
            try:
                yield _format_sse("snapshot", service.get_snapshot())
                last_heartbeat = time.monotonic()
                while True:
                    if await request.is_disconnected():
                        break
                    sent_any = False
                    while True:
                        try:
                            item = sub_queue.get_nowait()
                        except queue.Empty:
                            break
                        event_type = str(item.get("event") or item.get("type") or "snapshot")
                        payload = item.get("data", item)
                        yield _format_sse(event_type, payload)
                        sent_any = True
                    now = time.monotonic()
                    if not sent_any and now - last_heartbeat >= 15.0:
                        yield _format_sse("heartbeat", {"ts": time.time()})
                        last_heartbeat = now
                    await asyncio.sleep(0.25)
            finally:
                service.unsubscribe_events(sub_queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    if resolved_static.exists():
        for sub in ("css", "js", "assets"):
            sub_dir = resolved_static / sub
            if sub_dir.is_dir():
                app.mount(f"/{sub}", StaticFiles(directory=str(sub_dir)), name=f"static-{sub}")
        app.mount("/static", StaticFiles(directory=str(resolved_static)), name="static-root")

    return app
