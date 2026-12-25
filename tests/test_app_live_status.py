from globalban.app import _format_react_trace, _prevention_status


def test_prevention_status_never_labels_dry_run_as_executed() -> None:
    summary, was_executed = _prevention_status(
        {
            "score": 95,
            "prevention_actions": [
                {
                    "action_type": "block_ip",
                    "target": "203.0.113.8",
                    "status": "prevented_dry_run",
                }
            ],
        }
    )

    assert was_executed is False
    assert "DRY-RUN" in summary
    assert "chưa thực thi" in summary


def test_prevention_status_counts_only_confirmed_execution() -> None:
    summary, was_executed = _prevention_status(
        {
            "prevention_actions": [
                {
                    "action_type": "block_ip",
                    "target": "203.0.113.8",
                    "status": "executed",
                },
                {
                    "action_type": "disable_user",
                    "target": "demo",
                    "status": "rejected",
                },
            ]
        }
    )

    assert was_executed is True
    assert "ĐÃ THỰC THI: BLOCK_IP: 203.0.113.8" in summary
    assert "TỪ CHỐI: DISABLE_USER: demo" in summary


def test_prevention_status_does_not_infer_execution_from_legacy_flag() -> None:
    summary, was_executed = _prevention_status({"auto_prevented": True})

    assert was_executed is False
    assert "không xác định" in summary.lower()


def test_react_trace_shows_tool_observation_without_internal_reasoning() -> None:
    summary = _format_react_trace(
        (
            {
                "step": 1,
                "thought": "Do not show this internal reasoning.",
                "action": "security_event_collector",
                "action_input": {"event_id": 4104},
                "observation": "Found one matching event.",
            },
            {
                "step": 2,
                "action": "FINAL_ANSWER",
                "observation": "Conclusion reached.",
            },
        )
    )

    assert "security_event_collector" in summary
    assert "Found one matching event." in summary
    assert "Do not show this internal reasoning." not in summary
    assert "Conclusion reached." not in summary
