from datetime import datetime, timedelta, timezone

from globalban.detection.sequence import SequenceCorrelator
from globalban.models.events import WindowsEvent


def make_event(event_id: int, at: datetime, **fields: str) -> WindowsEvent:
    return WindowsEvent(
        timestamp=at,
        event_id=event_id,
        provider="Security",
        fields=fields,
        host="WS-01",
    )


def test_sequence_correlator_links_login_process_and_persistence():
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)

    assert detector.add(make_event(4624, start, TargetUserName="alice")) is None
    assert detector.add(
        make_event(4688, start + timedelta(seconds=5), TargetUserName="alice", ProcessId="10")
    ) is None
    candidate = detector.add(
        make_event(4698, start + timedelta(seconds=10), TargetUserName="alice")
    )

    assert candidate is not None
    assert candidate.score == 100
    assert candidate.event_ids == (4624, 4688, 4698)
    assert "persistence" in " ".join(candidate.reasons)


def test_duplicate_event_is_ignored():
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)
    event = make_event(1102, start, SubjectUserName="admin")

    first = detector.add(event)
    second = detector.add(event)

    assert first is not None
    assert second is None


def test_behavior_signals_can_raise_risk_without_special_event_id():
    event = make_event(
        9999,
        datetime(2025, 1, 1, tzinfo=timezone.utc),
        SubjectUserName="alice",
        NewProcessName="C:\\Users\\Public\\stage.exe",
        CommandLine="powershell.exe -EncodedCommand abc",
    )

    candidate = SequenceCorrelator(window_seconds=300).add(event)

    assert candidate is not None
    assert "encoded or obfuscated execution behavior" in candidate.reasons


def test_old_event_state_is_pruned_from_inactive_buckets():
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)

    detector.add(make_event(1102, start, TargetUserName="old-user"))
    detector.add(make_event(1102, start + timedelta(seconds=301), TargetUserName="new-user"))

    assert len(detector._events) == 1
    assert len(detector._fingerprints) == 1


def test_sysmon_file_drop_registry_and_network_c2_raise_risk_candidates():
    at = datetime(2025, 1, 1, tzinfo=timezone.utc)

    file_drop = make_event(
        11,
        at,
        User="alice",
        TargetFilename="C:\\Users\\alice\\Downloads\\payload.exe",
    )
    cand_file = SequenceCorrelator(window_seconds=300).add(file_drop)
    assert cand_file is not None
    assert cand_file.score >= 60

    reg_persist = make_event(
        13,
        at + timedelta(seconds=1),
        User="alice",
        TargetObject="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    )
    cand_reg = SequenceCorrelator(window_seconds=300).add(reg_persist)
    assert cand_reg is not None
    assert cand_reg.score >= 60

    c2_conn = make_event(
        3,
        at + timedelta(seconds=2),
        User="alice",
        Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        DestinationIp="198.51.100.10",
        DestinationPort="4444",
    )
    cand_c2 = SequenceCorrelator(window_seconds=300).add(c2_conn)
    assert cand_c2 is not None
    assert cand_c2.score >= 60

def _ps_context(host_application: str, command_name: str = "", user: str = "BUITRONGTHUC\\thuc") -> str:
    return (
        "        Severity = Informational\r\n"
        "        Host Name = ConsoleHost\r\n"
        f"        Host Application = {host_application}\r\n"
        f"        Command Name = {command_name}\r\n"
        "        Command Type = Cmdlet\r\n"
        f"        User = {user}\r\n"
        "        Shell ID = Microsoft.PowerShell\r\n"
    )


def test_powershell_4103_context_info_exposes_real_command_line():
    from globalban.ingestion.parser import parse_windows_security_event

    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-PowerShell" /><EventID>4103</EventID>'
        '<EventRecordID>777</EventRecordID><TimeCreated SystemTime="2026-12-27T07:00:00.000000Z" />'
        '<Computer>BUITRONGTHUC</Computer></System><EventData>'
        '<Data Name="ContextInfo">' + _ps_context(
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command whoami /all; net user; systeminfo",
            "Out-Null",
        ) + '</Data><Data Name="UserData"></Data>'
        '<Data Name="Payload">CommandInvocation(Out-Null): "Out-Null"</Data>'
        '</EventData></Event>'
    )
    event = parse_windows_security_event(xml)
    assert event is not None
    assert event.event_id == 4103
    assert event.username == "BUITRONGTHUC\\thuc"
    assert event.command_line.startswith("powershell.exe -NoProfile -ExecutionPolicy Bypass")
    assert "[Command: Out-Null]" in event.command_line

    candidate = SequenceCorrelator(window_seconds=300).add(event)
    assert candidate is not None
    assert candidate.score >= 60
    assert any("discovery" in reason for reason in candidate.reasons)


def test_powershell_4103_encoded_and_persistence_commands_alert():
    start = datetime(2026, 12, 27, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)
    encoded = detector.add(make_event(
        4103, start,
        ContextInfo=_ps_context("powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAA=="),
    ))
    assert encoded is not None and encoded.score >= 60

    run_key = detector.add(make_event(
        4103, start + timedelta(seconds=2),
        ContextInfo=_ps_context(
            'powershell.exe -Command reg.exe add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v Stub /f'
        ),
    ))
    assert run_key is not None
    assert any("Run key" in reason for reason in run_key.reasons)

    service = detector.add(make_event(
        4103, start + timedelta(seconds=4),
        ContextInfo=_ps_context('powershell.exe -Command sc.exe create "EvilSvc" binPath= "cmd.exe /c x"'),
    ))
    assert service is not None
    assert any("service creation" in reason for reason in service.reasons)


def test_forwarder_get_winevent_polling_never_alerts_and_duplicates_are_suppressed():
    start = datetime(2026, 12, 27, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)
    poll = _ps_context(
        "powershell.exe -NoProfile -NonInteractive -Command $logs = @('Security'); foreach ($log in $logs) "
        "{ Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $start } -MaxEvents 200 | "
        "ForEach-Object { $_.ToXml() } }"
    )
    for offset in range(5):
        assert detector.add(make_event(4103, start + timedelta(seconds=offset), ContextInfo=poll)) is None

    attack = _ps_context("powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AA==")
    first = detector.add(make_event(4103, start + timedelta(seconds=10), ContextInfo=attack))
    repeat = detector.add(make_event(4103, start + timedelta(seconds=11), ContextInfo=attack))
    assert first is not None
    assert repeat is None


def test_single_benign_discovery_command_does_not_alert():
    start = datetime(2026, 12, 27, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)
    assert detector.add(make_event(4103, start, ContextInfo=_ps_context("powershell.exe -Command ipconfig /all"))) is None


def test_smb_admin_share_and_port_scan_trigger_detection():
    start = datetime(2026, 12, 27, tzinfo=timezone.utc)
    detector = SequenceCorrelator(window_seconds=300)

    smb_cand = detector.add(make_event(
        5140, start,
        SubjectUserName="redtest",
        IpAddress="192.168.52.134",
        ShareName="\\\\*\\IPC$",
    ))
    assert smb_cand is not None and smb_cand.score >= 60

    scan_detector = SequenceCorrelator(window_seconds=300)
    last = None
    for idx, port in enumerate((22, 80, 443, 445)):
        last = scan_detector.add(make_event(
            5156, start + timedelta(seconds=idx),
            Application="python.exe",
            DestAddress="192.168.52.135",
            DestPort=str(port),
        ))
    assert last is not None and last.score >= 60
    assert any("T1046" in reason for reason in last.reasons)

