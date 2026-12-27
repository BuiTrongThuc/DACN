"""Controlled, autonomous, and ReAct-as-Detector iterative runtime for Windows Event Log anomaly detection.

Implements 4 core ReAct-as-Detector capabilities:
1. Grey-Zone Triage ReAct Detector (30 <= score < 60): Actively investigates grey-zone signals
   (e.g. in-hours LOLBin execution like certutil -urlcache) via entity baseline rarity, RAG/LOLBin lookup,
   and follow-up execution checks to promote true attacks to ALERT (>= 85) or demote benign actions.
2. Cross-Channel Event Correlation ReAct: Links fragmented events across Security (4624/4688),
   PowerShell (4104), Sysmon (1/3/13), and System (7045) using LogonId and ProcessId to uncover remote attacker IPs.
3. Multi-Stage Kill-Chain Hunting ReAct: When an early tactic (e.g. Discovery T1033/T1016) is observed,
   proactively hunts downstream tactics (Persistence via Registry Run Event 13 / Scheduled Task 4698 / Service 7045,
   Collection, or C2) in the time window.
4. Comparative Sigma vs. UEBA Verdict ReAct: Arbitrates conflicts when Sigma and UEBA disagree
   (e.g. suppressing low-severity Sigma false positives on Developer accounts, or catching single-event
   high-severity Sigma attacks like Event 1102 / LSASS MiniDump that happen in working hours).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from globalban.agent.router import PreventionAction, ToolPlan, choose_prevention_actions, choose_tools
from globalban.agent.skills import (
    SkillRegistry,
    build_skill_registry,
    render_skill_prompt_section,
    select_relevant_skills,
)
from globalban.agent.tools import (
    TOOL_SPECS,
    ToolRegistry,
    ToolResult,
    build_investigative_registry,
    empty_registry,
)
from globalban.audit.logger import AuditLogger
from globalban.models.events import WindowsEvent


@dataclass(frozen=True, slots=True)
class ReActStep:
    """One iteration of the ReAct (Reason + Act) detection & investigation loop."""

    step: int
    thought: str
    action: str
    action_input: dict[str, Any]
    observation: Any


@dataclass(frozen=True, slots=True)
class ReActDetectionVerdict:
    """Active detection verdict produced by the ReAct-as-Detector loop and Multi-Model Consensus Judge."""

    initial_score: int
    final_score: int
    is_anomaly: bool
    verdict_type: str  # "GREY_ZONE_PROMOTED", "FALSE_POSITIVE_SUPPRESSED", "KILL_CHAIN_DETECTED", "CROSS_CHANNEL_CORRELATED", "SIGMA_CRITICAL_CONFIRMED", "CONFIRMED_ANOMALY", "CONFIRMED_BENIGN"
    active_react_patterns: tuple[str, ...]
    correlated_source_ips: tuple[str, ...]
    kill_chain_stages: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    rationale: str
    judge_models: tuple[str, ...] = ("qwen2.5:7b-instruct", "deepseek-r1:7b", "qwen2.5-coder:3b-instruct")
    consensus_votes: tuple[dict[str, Any], ...] = ()
    consensus_agreement: float = 1.0
    fallback_used: bool = False
    skills_used: tuple[str, ...] = ()
    skill_findings: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class AgentRun:
    plan: ToolPlan
    results: tuple[ToolResult, ...]
    prevention_actions: tuple[PreventionAction, ...] = ()
    react_steps: tuple[ReActStep, ...] = ()
    final_answer: str = ""
    detection_verdict: ReActDetectionVerdict | None = None


_REACT_TOOL_CATALOG_PROMPT = "\n".join(
    f"- {spec.name}: {spec.description} | args={spec.parameters_hint}"
    for spec in TOOL_SPECS
    if not spec.requires_approval
)

REACT_SYSTEM_PROMPT = (
    "You are an autonomous Local AI Windows Log Anomaly Detection Agent operating in a strict ReAct (Reason + Act) loop.\n"
    "Your primary mission is ANOMALY DETECTION on Windows Event Logs by executing 4 ReAct detection strategies:\n"
    "1. Grey-Zone Triage: When initial risk score is 30..59, check entity baseline rarity (behavioral_context_builder) and LOLBin intelligence (threat_intelligence_lookup) to promote stealthy attacks.\n"
    "2. Cross-Channel Correlation: Trace LogonId and ParentProcessId across PowerShell (4104), Security (4624/4688), and Sysmon (1/3/13) using process_monitor and security_event_collector.\n"
    "3. Multi-Stage Kill-Chain Hunting: After observing Discovery/Execution, proactively hunt Persistence (4698, 7045, Sysmon 13 Registry Run), Collection, or C2 in the window.\n"
    "4. Sigma vs. UEBA Arbitration: Use anomaly_detection_engine and behavioral_context_builder to resolve conflicts between static Sigma rules and UEBA profiles.\n\n"
    "Available read-only detection & investigation tools:\n"
    f"{_REACT_TOOL_CATALOG_PROMPT}\n"
    "- FINAL_ANSWER: Conclude the detection verdict once all evidence is verified.\n\n"
    "Respond ONLY with a valid JSON object in this exact schema:\n"
    '{"thought": "<reasoning about what evidence is missing or what was just found>", '
    '"action": "<tool_name or FINAL_ANSWER>", '
    '"action_input": {<tool arguments>}, '
    '"final_answer": "<fill only when action is FINAL_ANSWER>"}'
)


def strip_reasoning_think_tags(raw_text: str) -> str:
    """Strip <think>...</think> blocks emitted by reasoning models like deepseek-r1:7b before JSON/report parsing."""
    if not raw_text:
        return ""
    return re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL | re.IGNORECASE).strip()


def parse_react_decision(raw_text: str) -> dict[str, Any] | None:
    """Parse a JSON or text ReAct decision (thought, action, action_input, final_answer) from local LLM output."""
    if not raw_text:
        return None
    cleaned = strip_reasoning_think_tags(raw_text)
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group(0))
            if isinstance(obj, dict) and ("action" in obj or "tool" in obj or "final_answer" in obj):
                action = str(obj.get("action") or obj.get("tool") or "FINAL_ANSWER").strip()
                thought = str(obj.get("thought") or obj.get("reasoning") or "Analyzing evidence.").strip()
                action_input = obj.get("action_input") or obj.get("arguments") or {}
                if not isinstance(action_input, dict):
                    action_input = {}
                final_answer = str(obj.get("final_answer") or obj.get("conclusion") or "").strip()
                return {
                    "thought": thought,
                    "action": action,
                    "action_input": action_input,
                    "final_answer": final_answer,
                }
        except json.JSONDecodeError:
            pass
    return None


def parse_judge_vote(raw_text: str, model_name: str = "qwen2.5:7b-instruct") -> dict[str, Any] | None:
    """Parse a JSON consensus judge vote ({is_anomaly, score, rationale}) from a local judge model (including deepseek-r1:7b)."""
    if not raw_text:
        return None
    cleaned = strip_reasoning_think_tags(raw_text)
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if not match:
        return None
    try:
        obj = json.loads(match.group(0))
        if not isinstance(obj, dict):
            return None
        if "score" not in obj and "is_anomaly" not in obj and "verdict" not in obj:
            return None
        raw_score = obj.get("score", obj.get("risk_score", 75 if obj.get("is_anomaly") else 25))
        score = max(0, min(100, int(raw_score)))
        is_anomaly = bool(obj.get("is_anomaly", score >= 60))
        rationale = str(obj.get("rationale") or obj.get("reason") or "Consensus judge evaluation.").strip()
        return {
            "model": model_name,
            "score": score,
            "is_anomaly": is_anomaly,
            "rationale": rationale,
        }
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


class AgentRuntime:
    """Plan, execute ReAct-as-Detector multi-step loops, and run autonomous preventions."""

    def __init__(
        self,
        registry: ToolRegistry | None = None,
        audit_logger: AuditLogger | None = None,
        skill_registry: SkillRegistry | None = None,
    ) -> None:
        self._registry = registry or empty_registry()
        self._audit_logger = audit_logger
        self._skill_registry = skill_registry

    def run(
        self,
        events: tuple[WindowsEvent, ...],
        *,
        risk_score: int = 0,
        approved: bool = False,
        execute: bool = False,
        arguments: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> AgentRun:
        plan = choose_tools(events, risk_score=risk_score)
        self._record(
            "agent.plan",
            tools=plan.tools,
            risk_score=risk_score,
            execute=execute,
        )
        if not execute:
            return AgentRun(plan, ())
        supplied = arguments or {}
        results = tuple(self._invoke(tool, supplied.get(tool, {}), approved) for tool in plan.tools)
        return AgentRun(plan, results)

    def run_react_loop(
        self,
        query: str,
        *,
        events: Iterable[Any] = (),
        alerts: Iterable[Mapping[str, Any]] = (),
        raw_events: Iterable[Mapping[str, Any]] = (),
        baseline_summary: Mapping[str, Any] | None = None,
        baseline_events: Iterable[Any] = (),
        entity_profiler: Any = None,
        knowledge: Any = None,
        threat_intel_client: Any = None,
        skill_registry: SkillRegistry | None = None,
        soc_exception_path: str | Path = "globalban-soc-exceptions.jsonl",
        llm_step_fn: Callable[[list[dict[str, str]]], str | None] | None = None,
        fallback_llm_step_fns: Iterable[tuple[str, Callable[[list[dict[str, str]]], str | None]]] = (),
        judge_models: tuple[str, ...] = ("qwen2.5:7b-instruct", "deepseek-r1:7b", "qwen2.5-coder:3b-instruct"),
        judge_vote_fns: Mapping[str, Callable[[dict[str, Any]], dict[str, Any] | str | None]] | None = None,
        max_steps: int = 5,
        risk_score: int = 0,
    ) -> AgentRun:
        """Execute a genuine ReAct (Thought -> Action -> Observation) loop incorporating all 4 ReAct-as-Detector strategies,
        7 specialized Cybersecurity Skills (progressive disclosure), Auto-Fallback Chain (Method 2), and Multi-Model Consensus Judge (Method 1).
        """
        raw_items = list(events)
        win_events = tuple(ev for ev in raw_items if isinstance(ev, WindowsEvent))
        alert_list = [dict(a) for a in alerts]
        raw_event_list = [dict(e) for e in raw_events] + [
            dict(ev) for ev in raw_items if isinstance(ev, Mapping)
        ]
        all_context_events = list(win_events) + raw_event_list

        active_registry = self._registry
        probe = active_registry.invoke("process_monitor", {})
        if not probe.ok and probe.error == "tool handler is not wired":
            active_registry = build_investigative_registry(
                events=raw_items,
                alerts=alert_list,
                raw_events=raw_event_list,
                baseline_summary=baseline_summary,
                entity_profiler=entity_profiler,
                knowledge=knowledge,
                threat_intel_client=threat_intel_client,
            )

        active_skill_registry = skill_registry or self._skill_registry or build_skill_registry(
            events=all_context_events,
            baseline_events=baseline_events,
            soc_exception_path=soc_exception_path,
            audit_logger=self._audit_logger,
        )
        relevant_skills = select_relevant_skills(all_context_events, query=query)
        skill_prompt_section = render_skill_prompt_section(relevant_skills)
        effective_system_prompt = (
            f"{REACT_SYSTEM_PROMPT}\n\nSpecialized Cybersecurity Skills available for this incident:\n{skill_prompt_section}"
            if skill_prompt_section
            else REACT_SYSTEM_PROMPT
        )

        initial_score = risk_score or max((int(a.get("score", 0)) for a in alert_list), default=0)
        steps: list[ReActStep] = []
        tool_results: list[ToolResult] = []
        chosen_tools: list[str] = []
        final_conclusion = ""
        fallback_used = False
        fallback_fn_list = list(fallback_llm_step_fns)
        llm_available = llm_step_fn is not None or bool(fallback_fn_list)

        messages: list[dict[str, str]] = [
            {"role": "system", "content": effective_system_prompt},
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "investigation_query": query,
                        "initial_signal": {
                            "alerts_count": len(alert_list),
                            "events_count": len(win_events) + len(raw_event_list),
                            "initial_risk_score": initial_score,
                        },
                    },
                    ensure_ascii=False,
                ),
            },
        ]

        for step_idx in range(1, max_steps + 1):
            decision: dict[str, Any] | None = None
            if llm_available and llm_step_fn is not None:
                try:
                    raw_reply = llm_step_fn(messages)
                    decision = parse_react_decision(raw_reply or "")
                except Exception:
                    decision = None

            # Method 2: Auto-Fallback Chain across secondary local models if primary model fails or outputs invalid JSON
            if llm_available and decision is None and fallback_fn_list:
                for fb_model_name, fb_fn in fallback_fn_list:
                    try:
                        raw_reply = fb_fn(messages)
                        decision = parse_react_decision(raw_reply or "")
                        if decision is not None:
                            fallback_used = True
                            self._record(
                                "agent.react_fallback_model",
                                step=step_idx,
                                fallback_model=fb_model_name,
                            )
                            break
                    except Exception:
                        continue

            if decision is None:
                if llm_step_fn is not None or fallback_fn_list:
                    fallback_used = True
                # Circuit-breaker: once all LLM candidates fail/timeout on a step, run remaining steps immediately via fast local ReAct policy
                llm_available = False
                decision = self._local_react_detector_step(
                    step_idx=step_idx,
                    query=query,
                    initial_score=initial_score,
                    events=win_events,
                    alerts=alert_list,
                    raw_events=raw_event_list,
                    previous_steps=steps,
                )

            thought = str(decision.get("thought") or f"Step {step_idx} detection reasoning.")
            action = str(decision.get("action") or "FINAL_ANSWER").strip()
            action_input = decision.get("action_input")
            if not isinstance(action_input, dict):
                action_input = {}

            if action.upper() in {"FINAL_ANSWER", "FINISH", "CONCLUDE", "NONE"}:
                final_conclusion = str(decision.get("final_answer") or thought)
                self._record(
                    "agent.react_conclude",
                    step=step_idx,
                    thought=thought,
                    selected_tools=chosen_tools,
                )
                break

            if active_skill_registry.has_skill(action):
                skill_res = active_skill_registry.invoke(action, action_input)
                result = ToolResult(
                    tool=skill_res.skill,
                    ok=skill_res.ok,
                    output=skill_res.output,
                    error=skill_res.error,
                )
            else:
                result = active_registry.invoke(action, action_input, approved=False)
            tool_results.append(result)
            if action not in chosen_tools:
                chosen_tools.append(action)

            obs_payload = result.output if result.ok else {"error": result.error}
            react_step = ReActStep(
                step=step_idx,
                thought=thought,
                action=action,
                action_input=action_input,
                observation=obs_payload,
            )
            steps.append(react_step)
            self._record(
                "agent.react_step",
                step=step_idx,
                thought=thought,
                tool=action,
                arguments=action_input,
                ok=result.ok,
                error=result.error,
            )

            messages.append(
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {"thought": thought, "action": action, "action_input": action_input},
                        ensure_ascii=False,
                    ),
                }
            )
            messages.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {"observation": obs_payload},
                        ensure_ascii=False,
                        default=str,
                    )[:2000],
                }
            )

        verdict = self._synthesize_detection_verdict(
            initial_score=initial_score,
            steps=steps,
            judge_models=judge_models,
            judge_vote_fns=judge_vote_fns,
            fallback_used=fallback_used,
            skill_registry=active_skill_registry,
            relevant_skills=relevant_skills,
        )
        if not final_conclusion and steps:
            judge_label = ", ".join(verdict.judge_models)
            final_conclusion = (
                f"[{verdict.verdict_type}] Điểm ban đầu={verdict.initial_score}/100 -> "
                f"Điểm sau ReAct={verdict.final_score}/100 ({'BẤT THƯỜNG' if verdict.is_anomaly else 'BÌNH THƯỜNG'}, "
                f"Hội đồng giám khảo=[{judge_label}], Đồng thuận={verdict.consensus_agreement:.0%}). "
                f"{verdict.rationale}"
            )

        base_plan = choose_tools(win_events, risk_score=verdict.final_score)
        merged_mitre = tuple(dict.fromkeys(list(verdict.mitre_techniques) + list(base_plan.mitre_attack)))
        merged_skills = tuple(dict.fromkeys(list(verdict.skills_used) + list(relevant_skills) + list(base_plan.skills)))
        dynamic_plan = ToolPlan(
            attack_hypotheses=base_plan.attack_hypotheses,
            tools=tuple(chosen_tools),
            mitre_attack=merged_mitre,
            requires_approval=base_plan.requires_approval,
            reasons=base_plan.reasons + (verdict.rationale,),
            behavioral_indicators=base_plan.behavioral_indicators,
            skills=merged_skills,
        )
        return AgentRun(
            plan=dynamic_plan,
            results=tuple(tool_results),
            react_steps=tuple(steps),
            final_answer=final_conclusion,
            detection_verdict=verdict,
        )

    @staticmethod
    def _local_react_detector_step(
        *,
        step_idx: int,
        query: str,
        initial_score: int,
        events: tuple[WindowsEvent, ...],
        alerts: list[dict[str, Any]],
        raw_events: list[dict[str, Any]],
        previous_steps: list[ReActStep],
    ) -> dict[str, Any]:
        """Adaptive local ReAct-as-Detector policy implementing all 4 detection patterns:
        1. Grey-Zone Triage & De-obfuscation
        2. Cross-Channel Event Correlation (LogonId / ParentProcessId)
        3. Multi-Stage Kill-Chain Hunting (Discovery -> Persistence / Collection / C2)
        4. Comparative Sigma vs. UEBA Conflict Arbitration
        """
        used_actions = [s.action for s in previous_steps]
        obs_by_action: dict[str, dict[str, Any]] = {
            s.action: s.observation for s in previous_steps if isinstance(s.observation, dict)
        }

        target_host = ""
        target_user = ""
        if alerts:
            target_host = str(alerts[-1].get("host") or "")
            target_user = str(alerts[-1].get("username") or "")
        elif events:
            target_host = events[-1].host or ""
            target_user = events[-1].username or ""
        elif raw_events:
            target_host = str(raw_events[-1].get("host") or "")
            target_user = str(raw_events[-1].get("username") or "")

        # ── Step 1: Process Monitor (Inspect process tree, decode Base64, extract LogonId & LOLBins) ──
        if "process_monitor" not in used_actions:
            return {
                "thought": (
                    "[ReAct Bước 1 - Truy vết Tiến trình & Giải mã] Kiểm tra cây tiến trình cha-con (Event 4688 / Sysmon 1), "
                    "tự động giải mã Base64, trích xuất LogonId và nhận diện công cụ LOLBin."
                ),
                "action": "process_monitor",
                "action_input": {"host": target_host, "username": target_user},
            }

        proc_obs = obs_by_action.get("process_monitor", {})
        logon_ids = proc_obs.get("logon_ids") or []
        lolbins = proc_obs.get("lolbin_indicators") or []
        processes = proc_obs.get("processes") or []

        # ── Step 2: Cross-Channel Correlation & Multi-Stage Kill-Chain Hunting ──
        if "security_event_collector" not in used_actions:
            if logon_ids:
                thought = (
                    f"[ReAct Bước 2 - Tương quan Đa kênh theo LogonId] Phát hiện LogonId={logon_ids[0]} từ tiến trình; "
                    "truy ngược sang kênh Security (Event 4624/4625/4648) và Sysmon (Event 3/13) để tìm IP nguồn đăng nhập từ xa và hành vi cắm chốt."
                )
            else:
                thought = (
                    "[ReAct Bước 2 - Săn Chuỗi Kill-Chain Đa Giai Đoạn] Sau khi quan sát tiến trình thực thi/trinh sát, "
                    "chủ động quét rộng sang các kênh Security, PowerShell (4104), Sysmon (Event 13 Registry Run, Event 3 Network) "
                    "và System (7045 Service, 4698 Scheduled Task, 1102 Xóa log) để bắt chuỗi Kill-Chain."
                )
            return {
                "thought": thought,
                "action": "security_event_collector",
                "action_input": {
                    "event_ids": [1, 3, 10, 11, 13, 1102, 4104, 4624, 4625, 4648, 4688, 4698, 4702, 4720, 5156, 7045],
                    "host": target_host,
                    "username": target_user,
                },
            }

        # ── Step 3: Grey-Zone Triage & Sigma vs. UEBA Conflict Arbitration ──
        if "anomaly_detection_engine" not in used_actions:
            mode = "grey_zone_triage" if 25 <= initial_score < 60 else "sigma_vs_ueba_arbitration"
            return {
                "thought": (
                    f"[ReAct Bước 3 - Đối chứng Sigma vs. UEBA & Xử lý Vùng xám (mode={mode})] "
                    "Chạy bộ kiểm tra đối chứng để phát hiện mâu thuẫn giữa Luật Sigma tĩnh và điểm hành vi UEBA."
                ),
                "action": "anomaly_detection_engine",
                "action_input": {"mode": mode, "host": target_host, "username": target_user},
            }

        anom_obs = obs_by_action.get("anomaly_detection_engine", {})
        conflict = str(anom_obs.get("sigma_ueba_conflict") or "none")

        # ── Step 4: Behavioral Context Builder (Verify EntityProfile habit & executable rarity) ──
        if "behavioral_context_builder" not in used_actions:
            sample_exe = ""
            if processes and isinstance(processes[-1], dict):
                sample_exe = str(processes[-1].get("executable") or "")
            return {
                "thought": (
                    f"[ReAct Bước 4 - Kiểm chứng Hồ sơ Thói quen UEBA (conflict={conflict})] "
                    "Đối chiếu tiến trình và khung giờ với hồ sơ 5 ngày lịch sử của cặp (Host, User) "
                    "để xác định đây là thao tác quen thuộc của Developer hay hành vi lần đầu xuất hiện (first-seen) trên nhân viên văn phòng."
                ),
                "action": "behavioral_context_builder",
                "action_input": {"host": target_host, "username": target_user, "executable": sample_exe},
            }

        # ── Step 5: Threat Intelligence & Local RAG Lookup (WinLOLBIN-GT / AD-GEN / MITRE ATT&CK) ──
        if "threat_intelligence_lookup" not in used_actions:
            indicator = query[:120]
            if lolbins and isinstance(lolbins[0], dict):
                indicator = f"{lolbins[0].get('token', '')} {lolbins[0].get('mitre_technique', '')}"
            elif processes and isinstance(processes[-1], dict):
                cmd = str(processes[-1].get("command_line") or "")
                if cmd:
                    indicator = cmd[:120]
            return {
                "thought": (
                    "[ReAct Bước 5 - Tra cứu Threat Intel & Kho RAG Nội bộ] "
                    "Đối chiếu chỉ báo dòng lệnh / LOLBin với kho WinLOLBIN-GT, AD-GEN và MITRE ATT&CK để khóa mã kỹ thuật tấn công."
                ),
                "action": "threat_intelligence_lookup",
                "action_input": {"indicator": indicator},
            }

        return {
            "thought": (
                "Đã hoàn tất cả 4 cơ chế ReAct-as-Detector (Xử lý vùng xám, Tương quan đa kênh, "
                "Săn chuỗi Kill-Chain và Phân xử mâu thuẫn Sigma vs. UEBA). Đủ bằng chứng ra phán quyết."
            ),
            "action": "FINAL_ANSWER",
            "action_input": {},
            "final_answer": "Completed 4-mode ReAct anomaly detection loop.",
        }

    @staticmethod
    def _synthesize_detection_verdict(
        *,
        initial_score: int,
        steps: list[ReActStep],
        judge_models: tuple[str, ...] = ("qwen2.5:7b-instruct", "deepseek-r1:7b", "qwen2.5-coder:3b-instruct"),
        judge_vote_fns: Mapping[str, Callable[[dict[str, Any]], dict[str, Any] | str | None]] | None = None,
        fallback_used: bool = False,
        skill_registry: SkillRegistry | None = None,
        relevant_skills: tuple[str, ...] = (),
    ) -> ReActDetectionVerdict:
        """Combine observations from the 4 ReAct-as-Detector steps, 7 Specialized Cybersecurity Skills,
        and Multi-Model Consensus Judge (Method 1) into an actionable detection verdict.
        """
        obs_map: dict[str, dict[str, Any]] = {
            s.action: s.observation for s in steps if isinstance(s.observation, dict)
        }
        proc_obs = obs_map.get("process_monitor", {})
        sec_obs = obs_map.get("security_event_collector", {})
        anom_obs = obs_map.get("anomaly_detection_engine", {})
        ctx_obs = obs_map.get("behavioral_context_builder", {})
        ti_obs = obs_map.get("threat_intelligence_lookup", {})

        active_patterns: list[str] = []
        mitre_list: list[str] = []
        rationale_parts: list[str] = []
        skills_used: list[str] = []
        skill_findings: list[dict[str, Any]] = []

        # Collect any skills already invoked explicitly during ReAct steps
        for step in steps:
            if isinstance(step.observation, dict) and step.observation.get("skill"):
                s_name = str(step.observation["skill"])
                if s_name not in skills_used:
                    skills_used.append(s_name)
                skill_findings.append(step.observation)

        # Evaluate relevant deterministic investigative skills not yet run in ReAct steps
        if skill_registry is not None:
            for s_name in relevant_skills:
                if s_name in skills_used or s_name in {"soc_feedback_learner", "dfir_timeline_exporter"}:
                    continue
                if skill_registry.has_skill(s_name):
                    s_res = skill_registry.invoke(s_name, {})
                    if s_res.ok:
                        skills_used.append(s_name)
                        skill_findings.append(s_res.output)

        lolbins = proc_obs.get("lolbin_indicators") or []
        decoded_b64 = proc_obs.get("decoded_base64_payloads") or []
        logon_ids = proc_obs.get("logon_ids") or []
        corr_ips = tuple(str(ip) for ip in (sec_obs.get("correlated_source_ips") or []))
        kill_stages = tuple(str(st) for st in (sec_obs.get("kill_chain_stages_found") or []))

        sigma_rules = anom_obs.get("sigma_matched_rules") or []
        has_high_sigma = bool(anom_obs.get("has_high_confidence_sigma", False))
        sigma_detected = bool(anom_obs.get("sigma_detected", False))

        role = str(ctx_obs.get("user_role") or "general")
        is_tech_baseline = bool(ctx_obs.get("is_technical_baseline", role == "dev"))
        is_off_hours = bool(ctx_obs.get("is_off_hours_activity", False))
        is_rare_exe = bool(ctx_obs.get("is_first_seen_or_rare_executable", False))

        for lb in lolbins:
            if isinstance(lb, dict) and lb.get("mitre_technique"):
                mitre_list.append(str(lb["mitre_technique"]))
        for sr in sigma_rules:
            if isinstance(sr, dict) and sr.get("mitre_technique"):
                mitre_list.append(str(sr["mitre_technique"]))

        final_score = initial_score
        verdict_type = "CONFIRMED_ANOMALY" if initial_score >= 60 else "CONFIRMED_BENIGN"

        # ── Pattern 2: Cross-Channel Event Correlation ──
        if logon_ids and corr_ips:
            active_patterns.append("cross_channel_correlation")
            final_score = max(final_score, 88)
            rationale_parts.append(
                f"Tương quan đa kênh qua LogonId={logon_ids[0]} nối sự kiện thực thi với phiên đăng nhập từ xa IP={corr_ips[0]}"
            )
            if "T1021" not in mitre_list:
                mitre_list.append("T1021")

        # ── Pattern 3: Multi-Stage Kill-Chain Hunting ──
        if len(kill_stages) >= 2 or ("persistence" in kill_stages and (is_rare_exe or is_off_hours)):
            active_patterns.append("multi_stage_kill_chain")
            final_score = max(final_score, 90)
            verdict_type = "KILL_CHAIN_DETECTED"
            rationale_parts.append(
                f"Phát hiện chuỗi Kill-Chain đa giai đoạn ({' -> '.join(kill_stages)}) trong cùng cửa sổ điều tra"
            )

        # ── Pattern 1: Grey-Zone Triage & De-obfuscation (30 <= initial_score < 60 or stealthy LOLBin) ──
        if (lolbins or decoded_b64 or (is_rare_exe and is_off_hours)) and (
            role == "vanphong" or is_rare_exe or decoded_b64
        ):
            if initial_score < 60:
                active_patterns.append("grey_zone_triage_promotion")
                if verdict_type != "KILL_CHAIN_DETECTED" or bool(lolbins):
                    verdict_type = "GREY_ZONE_PROMOTED"
            final_score = max(final_score, 85 if lolbins or decoded_b64 else 72)
            rationale_parts.append(
                "ReAct Grey-Zone Triage nâng điểm rủi ro do phát hiện tiến trình LOLBin/Base64 hiếm gặp lệch khỏi hồ sơ lịch sử"
            )

        # ── Pattern 4: Comparative Sigma vs. UEBA Verdict Resolution ──
        if has_high_sigma and final_score < 60:
            active_patterns.append("sigma_vs_ueba_arbitration_promote_critical_sigma")
            final_score = max(final_score, 90)
            verdict_type = "SIGMA_CRITICAL_CONFIRMED"
            rule_names = ", ".join(str(r.get("id")) for r in sigma_rules if isinstance(r, dict))
            rationale_parts.append(
                f"Phân xử Sigma vs. UEBA: Dù diễn ra trong giờ làm việc, luật Sigma mức Critical/High ({rule_names}) xác nhận hành vi tấn công tức thời"
            )
        elif (
            sigma_detected
            and not has_high_sigma
            and (role == "dev" or (is_tech_baseline and not is_rare_exe and initial_score <= 25))
            and not is_off_hours
            and not decoded_b64
            and "persistence" not in kill_stages
        ):
            active_patterns.append("sigma_vs_ueba_arbitration_suppress_fp")
            final_score = min(final_score, 20)
            verdict_type = "FALSE_POSITIVE_SUPPRESSED"
            rationale_parts.append(
                "Phân xử Sigma vs. UEBA (Context-Aware Hybrid): Khử báo động giả (FP) của luật Sigma mức Low/Medium vì khớp hồ sơ thói quen lịch sử sạch"
            )

        if verdict_type == "CONFIRMED_ANOMALY" and "cross_channel_correlation" in active_patterns:
            verdict_type = "CROSS_CHANNEL_CORRELATED"

        # ── Integrate Specialized Cybersecurity Skills (Skills 2, 3, 4, 5 & Skill 6 SOC Feedback) ──
        max_skill_boost = 0
        for sf in skill_findings:
            s_name = str(sf.get("skill") or "")
            s_boost = int(sf.get("risk_boost", 0) or 0)
            for m_id in sf.get("mitre_techniques") or ():
                if m_id:
                    mitre_list.append(str(m_id))
            if s_boost > 0:
                max_skill_boost = max(max_skill_boost, s_boost)
                active_patterns.append(f"skill:{s_name}")
                if s_name == "script_deobfuscator":
                    rationale_parts.append(
                        f"Skill giải mã đa tầng (script_deobfuscator) bóc tách {sf.get('max_layers_unwrapped', 1)} lớp làm rối ({', '.join(sf.get('semantic_intents', [])[:3]) or 'obfuscated'})"
                    )
                elif s_name == "process_lineage_forensics":
                    rationale_parts.append(
                        f"Skill phả hệ tiến trình (process_lineage_forensics) phát hiện {sf.get('anomalies_count', 0)} dấu hiệu giả mạo/chuỗi cha-con bất thường"
                    )
                elif s_name == "network_c2_analyzer":
                    rationale_parts.append(
                        "Skill phân tích mạng (network_c2_analyzer) phát hiện dấu hiệu C2 Beaconing / DNS Tunneling / IOC độc hại"
                    )
                elif s_name == "ad_lateral_hunter":
                    rationale_parts.append(
                        f"Skill săn AD/Lateral (ad_lateral_hunter) phát hiện {sf.get('findings_count', 0)} chỉ báo LSASS/Kerberos/Lateral/WMI/IFEO"
                    )

        if max_skill_boost > 0:
            promoted_floor = 88 if max_skill_boost >= 35 else (82 if max_skill_boost >= 25 else 70)
            final_score = min(100, max(final_score, initial_score + max_skill_boost, promoted_floor))
            if verdict_type in {"CONFIRMED_BENIGN", "FALSE_POSITIVE_SUPPRESSED"}:
                verdict_type = "SKILL_DETECTED_ANOMALY"

        # Skill 6: Check Human-in-the-Loop SOC-approved TTL-scoped exceptions (respecting critical invariants)
        if skill_registry is not None and skill_registry.has_skill("soc_feedback_learner"):
            soc_res = skill_registry.invoke(
                "soc_feedback_learner",
                {
                    "mitre_techniques": tuple(dict.fromkeys(mitre_list)),
                    "has_critical_sigma": has_high_sigma,
                },
            )
            if soc_res.ok and soc_res.output.get("suppressed"):
                if "soc_feedback_learner" not in skills_used:
                    skills_used.append("soc_feedback_learner")
                skill_findings.append(soc_res.output)
                active_patterns.append("skill:soc_feedback_learner_suppressed")
                final_score = min(final_score, 15)
                verdict_type = "SOC_EXCEPTION_SUPPRESSED"
                rationale_parts.append(str(soc_res.output.get("reason") or "Khớp ngoại lệ đã được SOC phê duyệt"))

        # ── Method 1: Multi-Model Consensus Judge (Hội đồng 3 Giám khảo đã cài đặt trên máy) ──
        active_judges = tuple(dict.fromkeys(judge_models)) or (
            "qwen2.5:7b-instruct",
            "deepseek-r1:7b",
            "qwen2.5-coder:3b-instruct",
        )
        votes: list[dict[str, Any]] = []
        evidence_summary = {
            "initial_score": initial_score,
            "evidence_score": final_score,
            "verdict_type": verdict_type,
            "lolbins_count": len(lolbins),
            "decoded_base64_count": len(decoded_b64),
            "sigma_detected": sigma_detected,
            "has_high_sigma": has_high_sigma,
            "user_role": role,
            "is_off_hours": is_off_hours,
            "is_rare_exe": is_rare_exe,
            "kill_chain_stages": list(kill_stages),
            "correlated_source_ips": list(corr_ips),
        }

        for j_model in active_judges:
            custom_vote: dict[str, Any] | None = None
            if judge_vote_fns and j_model in judge_vote_fns:
                try:
                    raw_v = judge_vote_fns[j_model](evidence_summary)
                    if isinstance(raw_v, dict):
                        custom_vote = parse_judge_vote(json.dumps(raw_v), j_model)
                    elif isinstance(raw_v, str):
                        custom_vote = parse_judge_vote(raw_v, j_model)
                    if custom_vote is None:
                        fallback_used = True
                except Exception:
                    fallback_used = True
                    custom_vote = None

            if custom_vote is not None:
                votes.append(custom_vote)
                continue

            # Deterministic specialized judge evaluation per 7B-8B model persona when running offline/fast
            if "deepseek" in j_model.lower():
                ds_score = final_score
                if (lolbins or decoded_b64 or is_rare_exe) and initial_score < 60 and final_score >= 60:
                    ds_score = max(final_score, 86)
                ds_rationale = (
                    "Giám khảo suy luận sâu (DeepSeek-R1:7B Deep Reasoning Judge) phân tích chuỗi nhân quả & vùng xám xác nhận bất thường"
                    if ds_score >= 60
                    else "Giám khảo suy luận sâu (DeepSeek-R1:7B) xác nhận chuỗi nhân quả khớp thói quen bình thường"
                )
                votes.append(
                    {
                        "model": j_model,
                        "role": "deep_reasoning_judge",
                        "score": ds_score,
                        "is_anomaly": ds_score >= 60,
                        "rationale": ds_rationale,
                    }
                )
            elif "coder" in j_model.lower():
                coder_score = final_score
                if decoded_b64 or lolbins:
                    coder_score = max(final_score, 88)
                coder_rationale = (
                    "Chuyên gia mã lệnh (Coder Judge) xác nhận payload Base64/LOLBin độc hại"
                    if (decoded_b64 or lolbins)
                    else ("Không phát hiện obfuscation độc hại trong dòng lệnh" if final_score < 60 else "Dòng lệnh có chỉ báo tấn công")
                )
                votes.append(
                    {
                        "model": j_model,
                        "role": "code_and_script_specialist",
                        "score": coder_score,
                        "is_anomaly": coder_score >= 60,
                        "rationale": coder_rationale,
                    }
                )
            elif "llama" in j_model.lower():
                sec_score = final_score
                if has_high_sigma or len(kill_stages) >= 2:
                    sec_score = max(final_score, 90)
                sec_rationale = (
                    "Giám khảo đối chứng MITRE ATT&CK (Llama3.1:8B-Instruct) đồng thuận nâng cảnh báo theo Kill-Chain / Sigma"
                    if sec_score >= 60
                    else "Giám khảo đối chứng MITRE ATT&CK (Llama3.1:8B-Instruct) xác nhận hoạt động nằm trong ngưỡng an toàn của hồ sơ UEBA"
                )
                votes.append(
                    {
                        "model": j_model,
                        "role": "mitre_counter_verification_judge",
                        "score": sec_score,
                        "is_anomaly": sec_score >= 60,
                        "rationale": sec_rationale,
                    }
                )
            else:
                votes.append(
                    {
                        "model": j_model,
                        "role": "primary_lead_judge",
                        "score": final_score,
                        "is_anomaly": final_score >= 60,
                        "rationale": "Giám khảo chính (Qwen2.5:7B-Instruct Primary Judge) tổng hợp bằng chứng 4 chế độ ReAct",
                    }
                )

        if votes:
            anomaly_votes = sum(1 for v in votes if bool(v.get("is_anomaly")))
            benign_votes = len(votes) - anomaly_votes
            majority_anomaly = anomaly_votes >= benign_votes
            agreement = round(max(anomaly_votes, benign_votes) / len(votes), 2)
            # If external judge votes were explicitly supplied, blend their consensus score with ReAct evidence
            if judge_vote_fns:
                avg_vote_score = int(round(sum(int(v["score"]) for v in votes) / len(votes)))
                if majority_anomaly:
                    final_score = max(final_score, avg_vote_score, 60)
                else:
                    final_score = min(final_score, avg_vote_score, 55)
            active_patterns.append("multi_model_consensus_judge")
        else:
            agreement = 1.0

        is_anomaly = final_score >= 60
        if not rationale_parts:
            rationale_parts.append(
                "Xác nhận bất thường qua vòng lặp ReAct"
                if is_anomaly
                else "Hoạt động khớp hồ sơ bình thường sau khi kiểm tra ReAct"
            )
        rationale_parts.append(
            f"Hội đồng giám khảo ({', '.join(active_judges)}) đồng thuận {agreement:.0%}"
        )

        return ReActDetectionVerdict(
            initial_score=initial_score,
            final_score=final_score,
            is_anomaly=is_anomaly,
            verdict_type=verdict_type,
            active_react_patterns=tuple(dict.fromkeys(active_patterns)),
            correlated_source_ips=corr_ips,
            kill_chain_stages=kill_stages,
            mitre_techniques=tuple(dict.fromkeys(mitre_list)),
            rationale="; ".join(rationale_parts),
            judge_models=active_judges,
            consensus_votes=tuple(votes),
            consensus_agreement=agreement,
            fallback_used=fallback_used,
            skills_used=tuple(dict.fromkeys(skills_used)),
            skill_findings=tuple(skill_findings),
        )

    def run_autonomous(
        self,
        events: Iterable[WindowsEvent],
        *,
        risk_score: int = 0,
        reasons: Iterable[str] = (),
        enforcer: Any = None,
    ) -> AgentRun:
        """Fully autonomous AI Agent execution: run ReAct investigation, plan, and immediately prevent abnormal behavior."""
        event_tuple = tuple(events)
        react_run = self.run_react_loop(
            "Investigate abnormal Windows event chain",
            events=event_tuple,
            risk_score=risk_score,
        )
        plan = react_run.plan
        effective_score = (
            react_run.detection_verdict.final_score
            if react_run.detection_verdict is not None
            else risk_score
        )
        preventions = choose_prevention_actions(
            event_tuple,
            risk_score=effective_score,
            reasons=reasons,
        )
        self._record(
            "agent.autonomous_plan",
            tools=plan.tools,
            risk_score=effective_score,
            react_steps_count=len(react_run.react_steps),
            prevention_count=len(preventions),
            preventions=[
                {
                    "action_type": p.action_type,
                    "target": p.target,
                    "command": list(p.command),
                    "reason": p.reason,
                }
                for p in preventions
            ],
        )
        results: list[ToolResult] = list(react_run.results)
        if enforcer is not None and hasattr(enforcer, "auto_prevent") and effective_score >= 60:
            outcomes = enforcer.auto_prevent(
                event_tuple,
                risk_score=effective_score,
                reasons=reasons,
            )
            for outcome in outcomes:
                results.append(
                    ToolResult(
                        tool="action_enforcer",
                        ok=outcome.status != "rejected",
                        output=outcome.to_dict(),
                        error=None if outcome.status != "rejected" else outcome.message,
                    )
                )
                self._record(
                    "agent.autonomous_prevention",
                    action_type=outcome.action_type,
                    target=outcome.target,
                    status=outcome.status,
                    command=list(outcome.command),
                    message=outcome.message,
                )
        return AgentRun(
            plan,
            tuple(results),
            preventions,
            react_run.react_steps,
            react_run.final_answer,
            react_run.detection_verdict,
        )

    def run_function_calls(
        self,
        calls: tuple[Mapping[str, Any], ...],
        *,
        approved: bool = False,
    ) -> tuple[ToolResult, ...]:
        """Execute model-proposed calls only when their names are allowlisted."""
        results: list[ToolResult] = []
        for call in calls:
            name = call.get("name")
            arguments = call.get("arguments", {})
            if not isinstance(name, str) or not isinstance(arguments, Mapping):
                result = ToolResult(str(name), False, None, "invalid tool call")
                self._record(
                    "agent.tool_call",
                    tool=str(name),
                    approved=approved,
                    ok=False,
                    error=result.error,
                )
            else:
                result = self._invoke(name, arguments, approved)
            results.append(result)
        return tuple(results)

    def _invoke(
        self,
        name: str,
        arguments: Mapping[str, Any],
        approved: bool,
    ) -> ToolResult:
        result = self._registry.invoke(name, arguments, approved=approved)
        self._record(
            "agent.tool_call",
            tool=name,
            approved=approved,
            ok=result.ok,
            error=result.error,
        )
        return result

    def _record(self, event: str, **details: Any) -> None:
        if self._audit_logger is not None:
            self._audit_logger.record(event, **details)
