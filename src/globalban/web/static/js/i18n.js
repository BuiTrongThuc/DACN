const DICT = {
  vi: {
    brand_sub: "ENTERPRISE SOC CONSOLE",
    nav_group_ops: "VẬN HÀNH SOC",
    nav_group_resp: "PHẢN ỨNG & KIỂM SOÁT",
    nav_group_infra: "HẠ TẦNG & CẤU HÌNH",
    nav_overview: "Tổng quan (Overview)",
    nav_triage: "Phân loại & Live Red Team",
    nav_copilot: "Trợ lý AI SOC Copilot",
    nav_prevention: "Trung tâm Ngăn chặn",
    nav_audit: "Nhật ký & Rollback",
    nav_telemetry: "Luồng Telemetry",
    nav_settings: "Proxy & Cấu hình",
    system_ready: "HỆ THỐNG SẴN SÀNG",
    system_running: "ĐANG GIÁM SÁT",
    system_live: "ĐANG GIÁM SÁT (LIVE)",
    start_monitor: "Bắt đầu giám sát",
    stop_monitor: "Dừng giám sát",
    loading_console: "Đang khởi tạo GlobalBan Security Console...",
    dry_run_badge: "DRY-RUN AN TOÀN",
    live_badge: "LIVE FIREWALL THẬT",
    running: "Đang chạy",
    stopped: "Đã dừng",
    overview_sub: "Giám sát hành vi Windows thời gian thực (Sigma + UEBA + 4-Mode ReAct Local AI)",
    kpi_events: "Sự kiện thu thập",
    kpi_alerts: "Cảnh báo phát hiện",
    kpi_prevented: "Hành động ngăn chặn",
    kpi_ai: "Local AI Runtime",
    pipeline_title: "LUỒNG PHÂN TÍCH (12 ALLOWLISTED TOOLS + 7 SKILLS)",
    mitre_title: "BẢN ĐỒ KỸ THUẬT MITRE ATT&CK & BENCHMARK",
    recent_events: "SỰ KIỆN & CẢNH BÁO GẦN ĐÂY",
    engine_console: "NHẬT KÝ ENGINE TRỰC TIẾP",
    triage_sub: "Phát hiện tấn công đa giai đoạn (Local + VMware Red Team Ingest) & ngăn chặn tức thì",
    start_live: "Khởi động Live Monitor",
    stop_live: "Dừng Live Monitor",
    refresh: "Làm mới",
    ask_copilot: "Hỏi AI Copilot",
    copilot_sub: "Hỏi đáp tiếng Việt/Anh về cảnh báo Windows, UEBA Baseline, 12 Tools & kho RAG",
    copilot_placeholder: "Nhập câu hỏi điều tra SOC (Enter để gửi)...",
    send: "Gửi",
    clear_chat: "Xóa hội thoại",
    suggestions_label: "Gợi ý hỏi tiếp:",
    prevention_sub: "Chứng minh ĐÃ chặn gì và CHẶN BẰNG CÁCH NÀO (4 bước pháp chứng + Firewall Inspector)",
    check_fw: "Kiểm tra Firewall thật",
    approve_block: "Phê duyệt Chặn IP",
    audit_sub: "Chuỗi nhật ký kiểm toán SHA-256 chống chỉnh sửa & Hoàn tác Firewall có TTL",
    verify_chain: "Kiểm tra Chuỗi Hash (SHA-256)",
    rollback_btn: "Hoàn tác (Rollback)",
    telemetry_sub: "Phân bổ kênh sự kiện Windows, Top IP nguồn và trạng thái hồ sơ UEBA Baseline",
    settings_sub: "Cấu hình nguồn log, Policy Gate, Local AI Runtime (100% Offline) & Egress Privacy Proxy",
    no_data: "Chưa có dữ liệu hiển thị.",
  },
  en: {
    brand_sub: "ENTERPRISE SOC CONSOLE",
    nav_group_ops: "OPERATIONS",
    nav_group_resp: "RESPONSE & GOVERNANCE",
    nav_group_infra: "INFRASTRUCTURE",
    nav_overview: "Overview",
    nav_triage: "Threat Triage & Red Team",
    nav_copilot: "AI SOC Copilot",
    nav_prevention: "Prevention Center",
    nav_audit: "Audit & Rollback",
    nav_telemetry: "Telemetry Stream",
    nav_settings: "Proxy & Settings",
    system_ready: "SYSTEM READY",
    system_running: "MONITORING",
    system_live: "MONITORING (LIVE)",
    start_monitor: "Start Monitor",
    stop_monitor: "Stop Monitor",
    loading_console: "Initializing GlobalBan Security Console...",
    dry_run_badge: "DRY-RUN SAFE",
    live_badge: "LIVE ENFORCING",
    running: "Running",
    stopped: "Stopped",
    overview_sub: "Real-time Windows Behavioral Detection (Sigma + UEBA + 4-Mode ReAct Local AI)",
    kpi_events: "Events Ingested",
    kpi_alerts: "Risk Signals",
    kpi_prevented: "Preventions",
    kpi_ai: "Local AI Runtime",
    pipeline_title: "ANALYSIS PIPELINE (12 ALLOWLISTED TOOLS + 7 SKILLS)",
    mitre_title: "MITRE ATT&CK COVERAGE & BENCHMARK",
    recent_events: "RECENT EVENTS & SIGNALS",
    engine_console: "LIVE ENGINE CONSOLE",
    triage_sub: "Multi-stage attack detection (Local + VMware Red Team Ingest) & autonomous containment",
    start_live: "Start Live Monitor",
    stop_live: "Stop Live Monitor",
    refresh: "Refresh",
    ask_copilot: "Ask AI Copilot",
    copilot_sub: "Ask in Vietnamese or English about Windows alerts, UEBA Baseline, 12 Tools & RAG",
    copilot_placeholder: "Ask a SOC investigation question (Press Enter to send)...",
    send: "Send",
    clear_chat: "Clear Chat",
    suggestions_label: "Follow-up:",
    prevention_sub: "Forensic proof of WHAT was stopped and HOW (4-step breakdown + Firewall Inspector)",
    check_fw: "Inspect Live Firewall",
    approve_block: "Approve IP Block",
    audit_sub: "Tamper-evident SHA-256 audit chain & TTL-guarded Firewall rollback",
    verify_chain: "Verify SHA-256 Chain",
    rollback_btn: "Rollback Selected",
    telemetry_sub: "Windows Event channel distribution, Top Source IPs, and UEBA Baseline profile health",
    settings_sub: "Log ingestion config, Policy Gate, Local AI Runtime (100% Offline) & Egress Privacy Proxy",
    no_data: "No data available yet.",
  },
};

let currentLang = "vi";

export function setLang(lang) {
  currentLang = lang === "en" ? "en" : "vi";
  document.documentElement.lang = currentLang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key && DICT[currentLang][key]) {
      el.textContent = DICT[currentLang][key];
    }
  });
}

export function getLang() {
  return currentLang;
}

export function t(key) {
  return DICT[currentLang]?.[key] || DICT.en[key] || key;
}
