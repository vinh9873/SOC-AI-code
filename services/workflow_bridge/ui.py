"""Self-contained all-in-one web UI for SOC-AI Triage (needs_human) & Approval Center.

Served directly by workflow-bridge on port 8090 with zero external CDN dependencies
so analysts can inspect full case details, AI analysis, Cortex enrichment, Wazuh
context, TheHive observables/tasks/comments, approve/reject SOAR actions via LDAPS,
and add notes or resolve cases without switching to other applications.
"""

from __future__ import annotations

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOC-AI Triage &amp; Approval Center</title>
  <style>
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --surface-3: #0f172a;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --green: #22c55e;
      --green-bg: rgba(34, 197, 94, 0.14);
      --red: #ef4444;
      --red-bg: rgba(239, 68, 68, 0.14);
      --amber: #f59e0b;
      --amber-bg: rgba(245, 158, 11, 0.15);
      --purple: #a855f7;
      --purple-bg: rgba(168, 85, 247, 0.15);
      --blue-bg: rgba(56, 189, 248, 0.14);
      --radius: 10px;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      min-height: 100vh;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .container { max-width: 1420px; margin: 0 auto; padding: 20px 24px 60px; }

    /* Header */
    header {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 22px;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .brand-icon {
      width: 42px; height: 42px; border-radius: 10px;
      background: linear-gradient(135deg, #0284c7, #6366f1);
      display: flex; align-items: center; justify-content: center;
      font-weight: 800; font-size: 18px; color: #fff;
    }
    .brand h1 { font-size: 20px; font-weight: 700; letter-spacing: -0.01em; }
    .brand p { font-size: 13px; color: var(--muted); }
    .header-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .btn {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 8px 14px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface-2); color: var(--text); font-size: 13px; font-weight: 600;
      cursor: pointer; transition: all 0.15s ease;
    }
    .btn:hover { border-color: var(--accent); background: #263449; }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn-primary { background: #0284c7; border-color: #0ea5e9; color: #fff; }
    .btn-primary:hover { background: #0369a1; }
    .btn-approve { background: #15803d; border-color: #16a34a; color: #fff; }
    .btn-approve:hover { background: #16a34a; border-color: #22c55e; }
    .btn-reject { background: #991b1b; border-color: #dc2626; color: #fff; }
    .btn-reject:hover { background: #dc2626; border-color: #ef4444; }
    .btn-sm { padding: 6px 11px; font-size: 12px; }
    .status-dot {
      width: 8px; height: 8px; border-radius: 50%; background: var(--green);
      display: inline-block; box-shadow: 0 0 8px var(--green);
    }

    /* KPI Grid */
    .kpi-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px; margin-bottom: 24px;
    }
    .kpi-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 16px 18px;
    }
    .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-value { font-size: 30px; font-weight: 700; margin-top: 4px; }
    .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
    .text-amber { color: var(--amber); }
    .text-purple { color: var(--purple); }
    .text-green { color: var(--green); }
    .text-muted { color: var(--muted); }

    /* Tabs & Toolbar */
    .tabs-bar {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 12px; margin-bottom: 16px;
    }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; }
    .tab-btn {
      padding: 10px 18px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--muted); font-size: 14px; font-weight: 600;
      cursor: pointer; display: flex; align-items: center; gap: 8px; transition: all 0.15s;
    }
    .tab-btn.active {
      background: var(--surface-2); color: var(--text); border-color: var(--accent);
      box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.25);
    }
    .badge-count {
      padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 700;
      background: var(--surface-2); color: var(--text);
    }
    .tab-btn.active .badge-count { background: var(--accent); color: #0b1120; }

    .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .search-input {
      background: var(--surface); border: 1px solid var(--border); color: var(--text);
      padding: 8px 12px; border-radius: 8px; font-size: 13px; min-width: 280px; outline: none;
    }
    .search-input:focus { border-color: var(--accent); }
    .filter-pills { display: flex; gap: 6px; flex-wrap: wrap; }
    .pill {
      padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border);
      background: var(--surface); color: var(--muted); font-size: 12px; font-weight: 600;
      cursor: pointer;
    }
    .pill.active { background: var(--blue-bg); color: var(--accent); border-color: var(--accent); }

    /* Case Cards */
    .case-list { display: flex; flex-direction: column; gap: 14px; }
    .case-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 18px 20px; transition: border-color 0.15s;
    }
    .case-card:hover { border-color: #475569; }
    .case-card.pending-active { border-left: 4px solid var(--amber); }
    .case-card.needs-human-card { border-left: 4px solid var(--purple); }
    .case-card.decided-approved { border-left: 4px solid var(--green); }
    .case-card.decided-rejected { border-left: 4px solid var(--red); }

    .card-top {
      display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between;
      gap: 12px; margin-bottom: 10px;
    }
    .card-headline {
      font-size: 15.5px; font-weight: 700; color: var(--text); cursor: pointer;
      display: inline-flex; align-items: center; gap: 8px;
    }
    .card-headline:hover { color: var(--accent); }
    .card-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; margin-top: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
    .tag {
      display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 6px;
      font-size: 12px; font-weight: 600;
    }
    .tag-amber { background: var(--amber-bg); color: var(--amber); }
    .tag-purple { background: var(--purple-bg); color: #d8b4fe; }
    .tag-green { background: var(--green-bg); color: #4ade80; }
    .tag-red { background: var(--red-bg); color: #f87171; }
    .tag-blue { background: var(--blue-bg); color: var(--accent); }
    .tag-gray { background: var(--surface-2); color: var(--muted); }

    .meta-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 10px 14px; background: rgba(15, 23, 42, 0.65); border: 1px solid #1e293b;
      border-radius: 8px; padding: 11px 14px; margin-bottom: 12px; font-size: 13px;
    }
    .meta-item label { display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
    .meta-item .val { font-weight: 600; word-break: break-all; margin-top: 2px; }

    .rationale-box {
      background: var(--surface-3); border: 1px solid #1e293b; border-radius: 8px;
      padding: 10px 14px; font-size: 13px; color: #cbd5e1; margin-bottom: 12px;
      white-space: pre-wrap;
    }
    .rationale-box strong { color: var(--text); }

    .cortex-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .card-footer {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 10px; padding-top: 10px; border-top: 1px solid #1e293b;
    }
    .action-btns { display: flex; gap: 8px; flex-wrap: wrap; }

    .empty-state {
      text-align: center; padding: 48px 20px; background: var(--surface);
      border: 1px dashed var(--border); border-radius: var(--radius); color: var(--muted);
    }

    /* Modals */
    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(2, 6, 23, 0.82);
      display: none; align-items: center; justify-content: center; z-index: 1000; padding: 16px;
    }
    .modal-backdrop.open { display: flex; }
    .modal {
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
      width: 100%; max-width: 540px; padding: 22px 24px; box-shadow: 0 24px 60px rgba(0,0,0,0.65);
      max-height: 92vh; overflow-y: auto;
    }
    .modal-xl { max-width: 1060px; padding: 24px 28px; }
    .modal-header {
      display: flex; align-items: flex-start; justify-content: space-between; gap: 16px;
      padding-bottom: 14px; border-bottom: 1px solid var(--border); margin-bottom: 18px;
    }
    .modal h2 { font-size: 18px; margin-bottom: 4px; }
    .modal .sub { font-size: 13px; color: var(--muted); }

    .section-box {
      background: var(--surface-3); border: 1px solid #1e293b; border-radius: 10px;
      padding: 16px 18px; margin-bottom: 16px;
    }
    .section-title {
      font-size: 13.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em;
      color: var(--accent); margin-bottom: 12px; display: flex; align-items: center; justify-content: space-between;
    }
    .kv-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 10px 16px; font-size: 13px;
    }
    .kv-item label { display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; }
    .kv-item div { font-weight: 600; word-break: break-word; margin-top: 2px; }

    .conf-bar-wrap { background: #1e293b; border-radius: 999px; height: 8px; overflow: hidden; margin-top: 6px; max-width: 180px; }
    .conf-bar { height: 100%; background: linear-gradient(90deg, #38bdf8, #22c55e); }

    table.data-table {
      width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 6px;
    }
    table.data-table th, table.data-table td {
      text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e293b; vertical-align: top;
    }
    table.data-table th { color: var(--muted); font-weight: 600; background: rgba(30, 41, 59, 0.5); }

    .timeline-item {
      border-left: 2px solid var(--border); padding: 6px 0 10px 14px; margin-left: 6px; font-size: 13px;
    }
    .timeline-meta { font-size: 11.5px; color: var(--muted); margin-bottom: 3px; }
    .timeline-body { white-space: pre-wrap; color: #e2e8f0; }

    .form-group { margin-bottom: 14px; }
    .form-group label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 5px; }
    .form-group input, .form-group select, .form-group textarea {
      width: 100%; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border);
      background: #0b1120; color: var(--text); font-size: 13.5px; outline: none; font-family: inherit;
    }
    .form-group input:focus, .form-group select:focus, .form-group textarea:focus { border-color: var(--accent); }
    .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    @media (max-width: 680px) { .form-row { grid-template-columns: 1fr; } }

    .modal-summary {
      background: #0b1120; border: 1px solid #1e293b; border-radius: 8px;
      padding: 12px; font-size: 13px; margin-bottom: 16px;
    }
    .modal-summary div { margin-bottom: 4px; word-break: break-all; }
    .modal-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
    .alert-box {
      padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-top: 10px; display: none;
    }
    .alert-error { background: var(--red-bg); border: 1px solid #dc2626; color: #fca5a5; }
    .alert-success { background: var(--green-bg); border: 1px solid #16a34a; color: #86efac; }
    pre.json-view {
      background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 14px;
      max-height: 360px; overflow: auto; font-size: 12px; color: #cbd5e1;
      white-space: pre-wrap; word-break: break-word; margin-top: 10px;
    }
    details summary { cursor: pointer; color: var(--muted); font-size: 12.5px; font-weight: 600; }
    details summary:hover { color: var(--text); }

    /* Admin Login Screen */
    .login-screen {
      min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 24px; background: radial-gradient(circle at 50% 18%, rgba(2, 132, 199, 0.14), transparent 55%), var(--bg);
    }
    .login-card {
      width: 100%; max-width: 440px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; padding: 30px 28px; box-shadow: 0 24px 64px rgba(0, 0, 0, 0.6);
    }
    .login-header { text-align: center; margin-bottom: 22px; }
    .login-logo {
      width: 52px; height: 52px; border-radius: 13px; margin: 0 auto 12px;
      background: linear-gradient(135deg, #0284c7, #6366f1);
      display: flex; align-items: center; justify-content: center;
      font-weight: 800; font-size: 20px; color: #fff; box-shadow: 0 8px 24px rgba(2, 132, 199, 0.35);
    }
    .login-header h1 { font-size: 19px; font-weight: 700; margin-bottom: 6px; }
    .login-header p { font-size: 13px; color: var(--muted); }
    .login-badge {
      display: inline-flex; align-items: center; gap: 6px; margin-top: 10px;
      padding: 4px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
      background: var(--blue-bg); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.3);
    }
    .user-chip {
      display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px;
      border-radius: 8px; background: rgba(34, 197, 94, 0.1); border: 1px solid rgba(34, 197, 94, 0.3);
      font-size: 12.5px; font-weight: 600; color: #86efac;
    }
  </style>
</head>
<body>
  <!-- Mandatory Administrator Login Gate -->
  <section class="login-screen" id="loginScreen">
    <div class="login-card">
      <div class="login-header">
        <div class="login-logo">SA</div>
        <h1>SOC-AI Triage &amp; Approval Center</h1>
        <p>Yêu cầu xác thực tài khoản Quản trị viên trước khi xem Case và phê duyệt phản ứng SOAR</p>
        <div class="login-badge">🔒 Active Directory LDAPS · Domain Admins</div>
      </div>
      <form id="loginForm" onsubmit="submitLogin(event)">
        <div class="form-group">
          <label for="loginUser">Tài khoản Quản trị (AD / UPN)</label>
          <input type="text" id="loginUser" required autocomplete="username" placeholder="VD: itadmin hoặc itadmin@soclabs.local" />
        </div>
        <div class="form-group">
          <label for="loginPass">Mật khẩu Quản trị</label>
          <input type="password" id="loginPass" required autocomplete="current-password" placeholder="Nhập mật khẩu Active Directory..." />
        </div>
        <div class="alert-box alert-error" id="loginError"></div>
        <button type="submit" class="btn btn-primary" id="btnLogin" style="width:100%;justify-content:center;padding:10px 16px;margin-top:6px;font-size:14px;">
          Đăng nhập Quản trị viên
        </button>
      </form>
    </div>
  </section>

  <div class="container" id="appShell" style="display:none;">
    <header>
      <div class="brand">
        <div class="brand-icon">SA</div>
        <div>
          <h1>SOC-AI Triage &amp; Approval Center</h1>
          <p>Bảng điều khiển tập trung — xem trọn bộ thông tin Case, AI Triage, Cortex, Wazuh &amp; phê duyệt SOAR ngay tại một nơi</p>
        </div>
      </div>
      <div class="header-actions">
        <span class="user-chip" id="adminBadge">🛡️ Quản trị viên</span>
        <span class="mono text-muted" id="lastUpdated"><span class="status-dot"></span> Đang tải...</span>
        <button class="btn" id="btnAutoRefresh" onclick="toggleAutoRefresh()">Tự động làm mới: BẬT (30s)</button>
        <button class="btn" onclick="loadCases()">Làm mới ngay</button>
        <button class="btn btn-reject" onclick="logoutAdmin()">Đăng xuất</button>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Chờ phê duyệt (Còn hạn)</div>
        <div class="kpi-value text-amber" id="kpiPending">-</div>
        <div class="kpi-sub">Cần quyết định Approve / Reject</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">LLM Verdict: needs_human</div>
        <div class="kpi-value text-purple" id="kpiNeedsHuman">-</div>
        <div class="kpi-sub">Cần Analyst điều tra &amp; kết luận</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Đã phê duyệt / Từ chối</div>
        <div class="kpi-value text-green" id="kpiDecided">-</div>
        <div class="kpi-sub">Hoàn tất quy trình LDAPS</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Đề xuất đã hết hạn</div>
        <div class="kpi-value text-muted" id="kpiExpired">-</div>
        <div class="kpi-sub">Quá thời hạn TTL của proposal</div>
      </div>
    </section>

    <div class="tabs-bar">
      <div class="tabs">
        <button class="tab-btn active" id="tabApproval" onclick="switchTab('approval')">
          Chờ phê duyệt (await_approval) <span class="badge-count" id="badgeApproval">0</span>
        </button>
        <button class="tab-btn" id="tabNeedsHuman" onclick="switchTab('needs_human')">
          LLM Verdict: needs_human <span class="badge-count" id="badgeNeedsHuman">0</span>
        </button>
        <button class="tab-btn" id="tabActions" onclick="switchTab('actions')">
          Hành động đã thực thi (SOAR) <span class="badge-count" id="badgeActions">0</span>
        </button>
      </div>
      <div class="toolbar">
        <div class="filter-pills" id="approvalFilters">
          <button class="pill active" data-filter="pending" onclick="setApprovalFilter('pending')">Đang chờ duyệt</button>
          <button class="pill" data-filter="decided" onclick="setApprovalFilter('decided')">Đã duyệt / Từ chối</button>
          <button class="pill" data-filter="expired" onclick="setApprovalFilter('expired')">Đã hết hạn</button>
          <button class="pill" data-filter="all" onclick="setApprovalFilter('all')">Tất cả</button>
        </div>
        <div class="filter-pills" id="nhFilters" style="display:none;">
          <button class="pill active" data-nhfilter="open" onclick="setNhFilter('open')">Chưa đóng</button>
          <button class="pill" data-nhfilter="resolved" onclick="setNhFilter('resolved')">Đã đóng</button>
          <button class="pill" data-nhfilter="all" onclick="setNhFilter('all')">Tất cả</button>
        </div>
        <div class="filter-pills" id="actionsFilters" style="display:none;">
          <button class="pill active" data-actfilter="active" onclick="setActionsFilter('active')">Đang hiệu lực</button>
          <button class="pill" data-actfilter="reverted" onclick="setActionsFilter('reverted')">Đã gỡ bỏ</button>
          <button class="pill" data-actfilter="all" onclick="setActionsFilter('all')">Tất cả</button>
        </div>
        <input type="text" class="search-input" id="searchInput" placeholder="Tìm theo Host, Rule ID, IP/Target, Case ID, Rationale..." oninput="render()" />
      </div>
    </div>

    <main id="caseList" class="case-list"></main>
  </div>

  <!-- Admin Session Decision Confirmation Modal -->
  <div class="modal-backdrop" id="decisionModal">
    <div class="modal">
      <h2 id="modalTitle">Xác nhận phê duyệt</h2>
      <p class="sub" id="modalSub">Thực thi quyết định dưới quyền phiên Quản trị viên đã xác thực LDAPS.</p>
      <div class="modal-summary" id="modalSummary"></div>
      <form id="decisionForm" onsubmit="submitDecision(event)">
        <input type="hidden" id="fGroupId" />
        <input type="hidden" id="fActionId" />
        <input type="hidden" id="fDecision" />
        <div class="form-group">
          <label for="fPassword">Xác nhận lại mật khẩu AD (tùy chọn — để trống để dùng phiên đăng nhập hiện tại)</label>
          <input type="password" id="fPassword" autocomplete="current-password" placeholder="Có thể để trống (đã xác thực phiên Quản trị viên)" />
        </div>
        <div class="alert-box alert-error" id="modalError"></div>
        <div class="alert-box alert-success" id="modalSuccess"></div>
        <div class="modal-actions">
          <button type="button" class="btn" onclick="closeDecisionModal()">Hủy</button>
          <button type="submit" class="btn" id="btnSubmitDecision">Xác nhận</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Revert Executed Action Confirmation Modal -->
  <div class="modal-backdrop" id="revertModal">
    <div class="modal">
      <h2>↩️ Gỡ bỏ / Hoàn tác hành động SOAR</h2>
      <p class="sub">Hệ thống sẽ thực thi hoàn tác ngay trên hạ tầng (mở khóa AD, gỡ chặn pfSense hoặc bỏ cô lập máy chủ) và ghi vào sổ cái kiểm toán.</p>
      <div class="modal-summary" id="revertSummary"></div>
      <form id="revertForm" onsubmit="submitRevert(event)">
        <input type="hidden" id="fRevertActionId" />
        <div class="form-group">
          <label for="fRevertReason">Lý do gỡ bỏ / hoàn tác</label>
          <input type="text" id="fRevertReason" placeholder="VD: Đã xác minh an toàn / hoàn tất kiểm thử" value="Quản trị viên gỡ bỏ thủ công qua Web UI" />
        </div>
        <div class="alert-box alert-error" id="revertError"></div>
        <div class="alert-box alert-success" id="revertSuccess"></div>
        <div class="modal-actions">
          <button type="button" class="btn" onclick="closeRevertModal()">Hủy</button>
          <button type="submit" class="btn btn-reject" id="btnSubmitRevert">Xác nhận gỡ bỏ</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Full All-in-One Investigation Modal -->
  <div class="modal-backdrop" id="detailModal">
    <div class="modal modal-xl">
      <div class="modal-header">
        <div>
          <h2 id="detailTitle">Đang tải chi tiết Case...</h2>
          <p class="sub mono" id="detailSub"></p>
        </div>
        <div class="action-btns">
          <div id="detailQuickApprove"></div>
          <button type="button" class="btn" onclick="closeDetailModal()">Đóng ✕</button>
        </div>
      </div>
      <div id="detailContent"></div>
    </div>
  </div>

  <script>
    let state = {
      authenticated: false,
      user: null,
      csrfToken: '',
      data: { summary: {}, await_approval: [], needs_human: [] },
      actionsData: { summary: {}, actions: [] },
      tab: 'approval',
      approvalFilter: 'pending',
      nhFilter: 'open',
      actionsFilter: 'active',
      autoRefresh: true,
      timer: null,
      activeDetailGroupId: null,
    };

    function showLoginGate(errMsg) {
      state.authenticated = false;
      state.user = null;
      state.csrfToken = '';
      state.data = { summary: {}, await_approval: [], needs_human: [] };
      if (state.timer) { clearInterval(state.timer); state.timer = null; }
      closeDecisionModal();
      closeRevertModal();
      closeDetailModal();
      document.getElementById('caseList').innerHTML = '';
      document.getElementById('appShell').style.display = 'none';
      document.getElementById('loginScreen').style.display = 'flex';
      const errBox = document.getElementById('loginError');
      if (errMsg) {
        errBox.textContent = errMsg;
        errBox.style.display = 'block';
      } else {
        errBox.style.display = 'none';
      }
      setTimeout(() => document.getElementById('loginUser').focus(), 50);
    }

    function enterAppShell(user, csrfToken) {
      state.authenticated = true;
      state.user = user || {};
      state.csrfToken = csrfToken || '';
      const disp = state.user.display_name || state.user.identity || 'Admin';
      const role = state.user.role ? ` · ${state.user.role}` : '';
      document.getElementById('adminBadge').textContent = `🛡️ ${disp} (${state.user.identity || ''}${role})`;
      document.getElementById('loginScreen').style.display = 'none';
      document.getElementById('appShell').style.display = 'block';
    }

    async function checkSessionBoot() {
      try {
        const res = await fetch('/api/ui/me', { cache: 'no-store' });
        if (!res.ok) {
          showLoginGate();
          return;
        }
        const body = await res.json();
        if (!body.authenticated) {
          showLoginGate();
          return;
        }
        enterAppShell(body.user, body.csrf_token);
        await loadCases();
        startTimer();
      } catch (_err) {
        showLoginGate();
      }
    }

    async function submitLogin(evt) {
      evt.preventDefault();
      const errBox = document.getElementById('loginError');
      const btn = document.getElementById('btnLogin');
      errBox.style.display = 'none';
      btn.disabled = true;
      btn.textContent = 'Đang xác thực Active Directory (LDAPS)...';
      try {
        const username = document.getElementById('loginUser').value.trim();
        const password = document.getElementById('loginPass').value;
        const res = await fetch('/api/ui/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password }),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.message || body.error || ('HTTP ' + res.status));
        document.getElementById('loginPass').value = '';
        enterAppShell(body.user, body.csrf_token);
        await loadCases();
        startTimer();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = 'block';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Đăng nhập Quản trị viên';
      }
    }

    async function logoutAdmin() {
      try {
        await fetch('/api/ui/logout', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-SOC-CSRF': state.csrfToken },
          body: '{}',
        });
      } catch (_err) {}
      showLoginGate();
    }

    function esc(str) {
      if (str === null || str === undefined) return '';
      return String(str)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;')
        .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }

    function fmtTime(ts) {
      if (!ts) return 'N/A';
      const ms = ts > 1e12 ? ts : ts * 1000;
      return new Date(ms).toLocaleString('vi-VN', { hour12: false });
    }

    function fmtRemaining(expTs, serverNow) {
      if (!expTs) return '';
      const diff = expTs - (serverNow || Math.floor(Date.now() / 1000));
      if (diff <= 0) return 'Đã hết hạn';
      const hrs = Math.floor(diff / 3600);
      const mins = Math.floor((diff % 3600) / 60);
      if (hrs > 0) return `Còn ${hrs}g ${mins}p`;
      return `Còn ${mins} phút`;
    }

    function severityBadge(sev) {
      const n = Number(sev || 0);
      if (n >= 12 || n === 4) return `<span class="tag tag-red">Severity: ${n >= 12 ? 'Wazuh ' + n + ' (Critical)' : 'Critical'}</span>`;
      if (n >= 8 || n === 3) return `<span class="tag tag-amber">Severity: ${n >= 8 ? 'Wazuh ' + n + ' (High)' : 'High'}</span>`;
      if (n >= 5 || n === 2) return `<span class="tag tag-blue">Severity: ${n >= 5 ? 'Wazuh ' + n + ' (Medium)' : 'Medium'}</span>`;
      if (n > 0) return `<span class="tag tag-gray">Severity: ${n}</span>`;
      return '';
    }

    function thehiveStatusBadge(st) {
      if (!st) return '';
      if (st === 'Resolved') return `<span class="tag tag-green">Case: Resolved</span>`;
      if (st === 'InProgress') return `<span class="tag tag-blue">Case: InProgress</span>`;
      return `<span class="tag tag-gray">Case: ${esc(st)}</span>`;
    }

    async function loadCases() {
      if (!state.authenticated) return;
      try {
        const [res, actRes] = await Promise.all([
          fetch('/api/ui/cases', { cache: 'no-store' }),
          fetch('/api/ui/actions', { cache: 'no-store' }).catch(() => null),
        ]);
        if (res.status === 401) {
          showLoginGate('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.');
          return;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        state.data = await res.json();
        if (actRes && actRes.ok) {
          state.actionsData = await actRes.json();
        }
        const s = state.data.summary || {};
        const as = (state.actionsData && state.actionsData.summary) || {};
        document.getElementById('kpiPending').textContent = s.pending_active ?? 0;
        document.getElementById('kpiNeedsHuman').textContent = s.needs_human ?? 0;
        document.getElementById('kpiDecided').textContent = s.pending_decided ?? 0;
        document.getElementById('kpiExpired').textContent = s.pending_expired ?? 0;
        document.getElementById('badgeApproval').textContent = s.pending_active ?? 0;
        document.getElementById('badgeNeedsHuman').textContent = s.needs_human ?? 0;
        document.getElementById('badgeActions').textContent = as.active_executed ?? 0;
        const nowStr = new Date().toLocaleTimeString('vi-VN', { hour12: false });
        document.getElementById('lastUpdated').innerHTML = `<span class="status-dot"></span> Cập nhật lúc ${nowStr}`;
        render();
      } catch (err) {
        document.getElementById('lastUpdated').textContent = 'Lỗi tải dữ liệu: ' + err.message;
      }
    }

    function switchTab(tab) {
      state.tab = tab;
      document.getElementById('tabApproval').classList.toggle('active', tab === 'approval');
      document.getElementById('tabNeedsHuman').classList.toggle('active', tab === 'needs_human');
      document.getElementById('tabActions').classList.toggle('active', tab === 'actions');
      document.getElementById('approvalFilters').style.display = tab === 'approval' ? 'flex' : 'none';
      document.getElementById('nhFilters').style.display = tab === 'needs_human' ? 'flex' : 'none';
      document.getElementById('actionsFilters').style.display = tab === 'actions' ? 'flex' : 'none';
      render();
    }

    function setActionsFilter(f) {
      state.actionsFilter = f;
      document.querySelectorAll('#actionsFilters .pill').forEach(el => {
        el.classList.toggle('active', el.dataset.actfilter === f);
      });
      render();
    }

    function setApprovalFilter(f) {
      state.approvalFilter = f;
      document.querySelectorAll('#approvalFilters .pill').forEach(el => {
        el.classList.toggle('active', el.dataset.filter === f);
      });
      render();
    }

    function setNhFilter(f) {
      state.nhFilter = f;
      document.querySelectorAll('#nhFilters .pill').forEach(el => {
        el.classList.toggle('active', el.dataset.nhfilter === f);
      });
      render();
    }

    function toggleAutoRefresh() {
      state.autoRefresh = !state.autoRefresh;
      const btn = document.getElementById('btnAutoRefresh');
      btn.textContent = state.autoRefresh ? 'Tự động làm mới: BẬT (30s)' : 'Tự động làm mới: TẮT';
      if (state.autoRefresh) startTimer();
      else if (state.timer) clearInterval(state.timer);
    }

    function startTimer() {
      if (state.timer) clearInterval(state.timer);
      state.timer = setInterval(() => { if (state.autoRefresh) loadCases(); }, 30000);
    }

    function renderCortex(jobs) {
      if (!Array.isArray(jobs) || jobs.length === 0) return '';
      const chips = jobs.map(j => {
        const tax = (j.taxonomies || []).map(t => `${t.predicate}=${t.value}`).join(', ') || j.status;
        const cls = j.status === 'Success' ? 'tag-blue' : 'tag-gray';
        return `<span class="tag ${cls}">Cortex ${esc(j.analyzer)}: ${esc(j.data)} → ${esc(tax)}</span>`;
      }).join('');
      return `<div class="cortex-row">${chips}</div>`;
    }

    function render() {
      const container = document.getElementById('caseList');
      const q = (document.getElementById('searchInput').value || '').trim().toLowerCase();
      const serverNow = (state.data.summary && state.data.summary.server_time) || Math.floor(Date.now() / 1000);

      if (state.tab === 'approval') {
        let items = state.data.await_approval || [];
        items = items.filter(it => {
          if (state.approvalFilter === 'pending') return it.approval_status === 'pending';
          if (state.approvalFilter === 'decided') return it.approval_status === 'approved' || it.approval_status === 'rejected';
          if (state.approvalFilter === 'expired') return it.approval_status === 'expired';
          return true;
        });
        if (q) items = items.filter(it => JSON.stringify(it).toLowerCase().includes(q));
        if (items.length === 0) {
          container.innerHTML = `<div class="empty-state">Không có case chờ phê duyệt nào khớp bộ lọc hiện tại.</div>`;
          return;
        }
        container.innerHTML = items.map(it => {
          let cardCls = 'pending-active';
          let statusTag = `<span class="tag tag-amber">⏳ Chờ phê duyệt (${esc(fmtRemaining(it.expires_at, serverNow))})</span>`;
          if (it.approval_status === 'approved') {
            cardCls = 'decided-approved';
            statusTag = `<span class="tag tag-green">✅ Đã phê duyệt bởi ${esc(it.approved_by)} (${esc(it.execution_status || 'executed')})</span>`;
          } else if (it.approval_status === 'rejected') {
            cardCls = 'decided-rejected';
            statusTag = `<span class="tag tag-red">❌ Đã từ chối bởi ${esc(it.approved_by)}</span>`;
          } else if (it.approval_status === 'expired') {
            cardCls = '';
            statusTag = `<span class="tag tag-gray">⌛ Đã hết hạn (${esc(fmtTime(it.expires_at))})</span>`;
          }

          const headline = it.title || `[${it.action || 'Action'}] ${it.target || it.group_id}`;
          const confPct = (it.confidence !== null && it.confidence !== undefined) ? Math.round(Number(it.confidence) * 100) + '%' : 'N/A';
          const mitre = (it.attack_techniques || []).length ? it.attack_techniques.join(', ') : '';
          const missing = (it.missing_info || []).length ? it.missing_info.join(', ') : '';

          const actionBtns = it.approval_status === 'pending'
            ? `<button class="btn btn-approve" onclick="openDecisionModal('${esc(it.group_id)}','${esc(it.action_id)}','approved')">✅ Phê duyệt (Approve)</button>
               <button class="btn btn-reject" onclick="openDecisionModal('${esc(it.group_id)}','${esc(it.action_id)}','rejected')">❌ Từ chối (Reject)</button>`
            : '';

          return `
            <article class="case-card ${cardCls}">
              <div class="card-top">
                <div>
                  <div class="card-headline" onclick="openFullDetail('${esc(it.group_id)}')">
                    <span>${esc(headline)}</span>
                  </div>
                  <div class="card-title-row">
                    <span class="tag tag-blue mono">Hành động: ${esc(it.action || 'unknown')}</span>
                    ${statusTag}
                    ${severityBadge(it.severity)}
                    ${thehiveStatusBadge(it.thehive_status)}
                    ${it.verdict ? `<span class="tag tag-gray">AI: ${esc(it.verdict)} (${confPct})</span>` : ''}
                    ${it.risk_score !== null && it.risk_score !== undefined ? `<span class="tag tag-gray">Risk: ${esc(it.risk_score)}</span>` : ''}
                    ${mitre ? `<span class="tag tag-purple mono">MITRE: ${esc(mitre)}</span>` : ''}
                  </div>
                </div>
                <div class="mono text-muted">Case ID: <strong>${esc(it.case_id || 'N/A')}</strong></div>
              </div>
              <div class="meta-grid">
                <div class="meta-item"><label>Máy chủ (Host)</label><div class="val">${esc(it.host || 'N/A')}</div></div>
                <div class="meta-item"><label>Wazuh Rule ID</label><div class="val mono">${esc(it.rule_id || 'N/A')}</div></div>
                <div class="meta-item"><label>Mục tiêu (Target)</label><div class="val mono">${esc(it.target || 'N/A')}</div></div>
                <div class="meta-item"><label>Hết hạn (TTL)</label><div class="val">${esc(fmtTime(it.expires_at))}</div></div>
                <div class="meta-item"><label>Thời điểm Triage</label><div class="val">${esc(fmtTime(it.completed_at))}</div></div>
                ${missing ? `<div class="meta-item"><label>Thông tin còn thiếu</label><div class="val text-amber">${esc(missing)}</div></div>` : ''}
              </div>
              ${it.rationale ? `<div class="rationale-box"><strong>Phân tích của AI (LLM Rationale):</strong> ${esc(it.rationale)}</div>` : ''}
              ${renderCortex(it.cortex_jobs)}
              <div class="card-footer">
                <div class="action-btns">
                  <button class="btn btn-primary btn-sm" onclick="openFullDetail('${esc(it.group_id)}')">📋 Xem toàn bộ thông tin &amp; Lịch sử</button>
                </div>
                <div class="action-btns">${actionBtns}</div>
              </div>
            </article>
          `;
        }).join('');
      } else if (state.tab === 'actions') {
        let items = (state.actionsData && state.actionsData.actions) || [];
        const actNow = (state.actionsData && state.actionsData.summary && state.actionsData.summary.server_time) || serverNow;
        items = items.filter(it => {
          if (state.actionsFilter === 'active') return it.status === 'executed';
          if (state.actionsFilter === 'reverted') return it.status === 'reverted';
          return true;
        });
        if (q) items = items.filter(it => JSON.stringify(it).toLowerCase().includes(q));
        if (items.length === 0) {
          container.innerHTML = `<div class="empty-state">Không có hành động SOAR nào khớp bộ lọc hiện tại.</div>`;
          return;
        }
        const actionLabels = {
          block_ip: '🚫 Chặn IP tường lửa (block_ip)',
          isolate_host: '🔒 Cô lập máy chủ (isolate_host)',
          revoke_sessions: '🔑 Khóa tài khoản & Thu hồi phiên (revoke_sessions)',
          quarantine_email: '📧 Cách ly email (quarantine_email)',
          close_alert: '✓ Đóng cảnh báo (close_alert)',
        };
        container.innerHTML = items.map(it => {
          const isExec = it.status === 'executed';
          const isRev = it.status === 'reverted';
          const cardCls = isExec ? 'decided-approved' : (isRev ? 'needs-human-card' : '');
          const stBadge = isExec
            ? `<span class="tag tag-green">⚡ Đang hiệu lực (${esc(fmtRemaining(it.expires_at, actNow) || 'vô thời hạn')})</span>`
            : (isRev
                ? `<span class="tag tag-gray">↩️ Đã gỡ bỏ lúc ${esc(fmtTime(it.reverted_at))}</span>`
                : `<span class="tag tag-amber">${esc(it.status)}</span>`);
          const detailStr = it.detail ? (typeof it.detail === 'string' ? it.detail : JSON.stringify(it.detail)) : '';
          return `
            <article class="case-card ${cardCls}">
              <div class="card-top">
                <div>
                  <div class="card-headline" style="cursor:default;">
                    <span>${esc(actionLabels[it.action] || it.action)} → <span class="mono">${esc(it.target)}</span></span>
                  </div>
                  <div class="card-title-row">
                    ${stBadge}
                    <span class="tag tag-blue">Cấp: ${esc(it.level || 'L1')}</span>
                    <span class="tag tag-gray">Loại mục tiêu: ${esc(it.target_type || 'N/A')}</span>
                  </div>
                </div>
                <div class="mono text-muted">Action ID: <strong>${esc(it.action_id || 'N/A')}</strong></div>
              </div>
              <div class="meta-grid">
                <div class="meta-item"><label>Hành động</label><div class="val mono">${esc(it.action)}</div></div>
                <div class="meta-item"><label>Mục tiêu (Target)</label><div class="val mono">${esc(it.target)}</div></div>
                <div class="meta-item"><label>Thời điểm thực thi</label><div class="val">${esc(fmtTime(it.executed_at))}</div></div>
                <div class="meta-item"><label>Hết hạn TTL</label><div class="val">${it.expires_at ? esc(fmtTime(it.expires_at)) : 'Không giới hạn'}</div></div>
                <div class="meta-item"><label>Group ID</label><div class="val mono">${esc(it.group_id || 'N/A')}</div></div>
              </div>
              ${detailStr ? `<div class="rationale-box"><strong>Chi tiết thực thi (Backend):</strong> <span class="mono">${esc(detailStr)}</span></div>` : ''}
              <div class="card-footer">
                <div class="text-muted" style="font-size:12px;">${it.revertable ? 'Nhấn Gỡ bỏ để hoàn tác hành động này ngay trên hạ tầng (AD / pfSense / Wazuh).' : 'Hành động này đã được gỡ bỏ hoặc không cần hoàn tác.'}</div>
                <div class="action-btns">
                  ${it.group_id ? `<button class="btn btn-sm" onclick="openFullDetail('${esc(it.group_id)}')">📋 Xem Case</button>` : ''}
                  ${it.revertable ? `<button class="btn btn-reject btn-sm" onclick="openRevertModal('${esc(it.action_id)}','${esc(it.action)}','${esc(it.target)}')">↩️ Gỡ bỏ / Hoàn tác</button>` : ''}
                </div>
              </div>
            </article>
          `;
        }).join('');
      } else {
        let items = state.data.needs_human || [];
        items = items.filter(it => {
          const st = it.thehive_status || 'New';
          if (state.nhFilter === 'open') return st !== 'Resolved';
          if (state.nhFilter === 'resolved') return st === 'Resolved';
          return true;
        });
        if (q) items = items.filter(it => JSON.stringify(it).toLowerCase().includes(q));
        if (items.length === 0) {
          container.innerHTML = `<div class="empty-state">Không có case needs_human nào khớp bộ lọc hiện tại.</div>`;
          return;
        }
        container.innerHTML = items.map(it => {
          const headline = it.title || `Rule ${it.rule_id || '?'} trên ${it.host || 'unknown'}`;
          const confPct = (it.confidence !== null && it.confidence !== undefined) ? Math.round(Number(it.confidence) * 100) + '%' : 'N/A';
          const mitre = (it.attack_techniques || []).length ? it.attack_techniques.join(', ') : '';
          const missing = (it.missing_info || []).length ? it.missing_info.join(', ') : '';
          return `
            <article class="case-card needs-human-card">
              <div class="card-top">
                <div>
                  <div class="card-headline" onclick="openFullDetail('${esc(it.group_id)}')">
                    <span>${esc(headline)}</span>
                  </div>
                  <div class="card-title-row">
                    <span class="tag tag-purple">🔍 needs_human</span>
                    ${severityBadge(it.severity)}
                    ${thehiveStatusBadge(it.thehive_status)}
                    <span class="tag tag-gray">Risk: ${esc(it.risk_score ?? 'N/A')}</span>
                    <span class="tag tag-gray">Độ tin cậy: ${confPct}</span>
                    ${it.category ? `<span class="tag tag-blue">${esc(it.category)}</span>` : ''}
                    ${mitre ? `<span class="tag tag-purple mono">MITRE: ${esc(mitre)}</span>` : ''}
                  </div>
                </div>
                <div class="mono text-muted">Case ID: <strong>${esc(it.case_id || 'N/A')}</strong></div>
              </div>
              <div class="meta-grid">
                <div class="meta-item"><label>Máy chủ (Host)</label><div class="val">${esc(it.host || 'N/A')}</div></div>
                <div class="meta-item"><label>Wazuh Rule ID</label><div class="val mono">${esc(it.rule_id || 'N/A')}</div></div>
                <div class="meta-item"><label>IP nguồn / User</label><div class="val mono">${esc([it.source_ip, it.user].filter(Boolean).join(' / ') || 'Không ghi nhận')}</div></div>
                <div class="meta-item"><label>Model AI</label><div class="val mono">${esc(it.model || 'N/A')}</div></div>
                <div class="meta-item"><label>Thời điểm Triage</label><div class="val">${esc(fmtTime(it.completed_at))}</div></div>
                ${missing ? `<div class="meta-item"><label>Lý do AI chưa kết luận</label><div class="val text-amber">${esc(missing)}</div></div>` : ''}
              </div>
              <div class="rationale-box"><strong>Phân tích của AI (LLM Rationale):</strong> ${esc(it.rationale || 'Không có mô tả chi tiết.')}</div>
              ${renderCortex(it.cortex_jobs)}
              <div class="card-footer">
                <div class="text-muted" style="font-size:12px;">Nhấn để xem trọn bộ log, observables, lịch sử xử lý và ghi chú/đóng Case ngay tại đây.</div>
                <div class="action-btns">
                  <button class="btn btn-primary btn-sm" onclick="openFullDetail('${esc(it.group_id)}')">📋 Xem toàn bộ thông tin &amp; Xử lý</button>
                </div>
              </div>
            </article>
          `;
        }).join('');
      }
    }

    function openRevertModal(actionId, action, target) {
      document.getElementById('fRevertActionId').value = actionId;
      document.getElementById('revertSummary').innerHTML = `
        <div><strong>Action ID:</strong> <span class="mono">${esc(actionId)}</span></div>
        <div><strong>Hành động:</strong> <span class="mono">${esc(action)}</span></div>
        <div><strong>Mục tiêu (Target):</strong> <span class="mono">${esc(target)}</span></div>
      `;
      document.getElementById('revertError').style.display = 'none';
      document.getElementById('revertSuccess').style.display = 'none';
      const btn = document.getElementById('btnSubmitRevert');
      btn.disabled = false;
      btn.textContent = 'Xác nhận gỡ bỏ';
      document.getElementById('revertModal').classList.add('open');
    }

    function closeRevertModal() {
      const el = document.getElementById('revertModal');
      if (el) el.classList.remove('open');
    }

    async function submitRevert(evt) {
      evt.preventDefault();
      const actionId = document.getElementById('fRevertActionId').value;
      const reason = document.getElementById('fRevertReason').value.trim() || 'manual_ui_revert';
      const errBox = document.getElementById('revertError');
      const okBox = document.getElementById('revertSuccess');
      const btn = document.getElementById('btnSubmitRevert');
      errBox.style.display = 'none';
      okBox.style.display = 'none';
      btn.disabled = true;
      btn.textContent = 'Đang gỡ bỏ trên hạ tầng...';
      try {
        const res = await fetch('/api/ui/revert-action', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-SOC-CSRF': state.csrfToken },
          body: JSON.stringify({ action_id: actionId, reason }),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.message || body.error || ('HTTP ' + res.status));
        okBox.textContent = `Đã gỡ bỏ thành công (status: ${body.status || 'reverted'}). Chi tiết: ${JSON.stringify(body.detail || {})}`;
        okBox.style.display = 'block';
        await loadCases();
        setTimeout(() => closeRevertModal(), 1600);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = 'block';
        btn.disabled = false;
        btn.textContent = 'Xác nhận gỡ bỏ';
      }
    }

    async function openFullDetail(groupId) {
      state.activeDetailGroupId = groupId;
      document.getElementById('detailTitle').textContent = 'Đang tải toàn bộ thông tin Case...';
      document.getElementById('detailSub').textContent = 'Group ID: ' + groupId;
      document.getElementById('detailQuickApprove').innerHTML = '';
      document.getElementById('detailContent').innerHTML = `<div class="empty-state">Đang tổng hợp dữ liệu từ SOC-AI, Cortex và TheHive...</div>`;
      document.getElementById('detailModal').classList.add('open');

      try {
        const res = await fetch('/api/ui/case-detail?group_id=' + encodeURIComponent(groupId), { cache: 'no-store' });
        if (res.status === 401) {
          showLoginGate('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.');
          return;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const d = await res.json();
        renderFullDetail(d);
      } catch (err) {
        document.getElementById('detailContent').innerHTML = `<div class="alert-box alert-error" style="display:block;">Không tải được chi tiết case: ${esc(err.message)}</div>`;
      }
    }

    function renderFullDetail(d) {
      const th = d.thehive || {};
      const thCase = th.case || {};
      const v = d.verdict || {};
      const prop = d.proposal;
      const ctx = d.event_context;
      const confPct = (v.confidence !== null && v.confidence !== undefined) ? Math.round(Number(v.confidence) * 100) : 0;

      document.getElementById('detailTitle').textContent = thCase.title || `Case ${d.case_id || d.group_id}`;
      document.getElementById('detailSub').textContent = `Group: ${d.group_id}  |  TheHive Case: ${d.case_id || 'N/A'}${thCase.number ? ' (#' + thCase.number + ')' : ''}`;

      // Quick Approve/Reject buttons inside detail modal if pending
      if (d.approval_status === 'pending' && prop && prop.action_id) {
        document.getElementById('detailQuickApprove').innerHTML = `
          <button class="btn btn-approve btn-sm" onclick="openDecisionModal('${esc(d.group_id)}','${esc(prop.action_id)}','approved')">✅ Phê duyệt</button>
          <button class="btn btn-reject btn-sm" onclick="openDecisionModal('${esc(d.group_id)}','${esc(prop.action_id)}','rejected')">❌ Từ chối</button>
        `;
      } else {
        document.getElementById('detailQuickApprove').innerHTML = '';
      }

      // Section 1: Overview
      const tagsHtml = (thCase.tags || []).map(t => `<span class="tag tag-gray">${esc(t)}</span>`).join(' ');
      const sec1 = `
        <div class="section-box">
          <div class="section-title"><span>① Tổng quan sự cố &amp; Trạng thái Case</span><div>${severityBadge(d.severity)} ${thehiveStatusBadge(thCase.status)}</div></div>
          <div class="kv-grid">
            <div class="kv-item"><label>Máy chủ (Host)</label><div>${esc(d.host || 'N/A')}</div></div>
            <div class="kv-item"><label>Wazuh Rule ID</label><div class="mono">${esc(d.rule_id || 'N/A')}</div></div>
            <div class="kv-item"><label>Mô tả Rule</label><div>${esc(d.rule_description || 'Xem phần mô tả / log bên dưới')}</div></div>
            <div class="kv-item"><label>Route xử lý</label><div class="mono">${esc(d.route || 'N/A')}</div></div>
            <div class="kv-item"><label>Điểm rủi ro (Risk Score)</label><div>${esc(d.risk_score ?? 'N/A')}</div></div>
            <div class="kv-item"><label>Model AI</label><div class="mono">${esc(d.model || 'N/A')}</div></div>
            <div class="kv-item"><label>Thời điểm Triage</label><div>${esc(fmtTime(d.completed_at))}</div></div>
            <div class="kv-item"><label>Tạo Case / TLP / PAP</label><div>${esc(fmtTime(thCase.createdAt))} · ${esc(thCase.tlpLabel || 'AMBER')} / ${esc(thCase.papLabel || 'AMBER')}</div></div>
          </div>
          ${tagsHtml ? `<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap;">${tagsHtml}</div>` : ''}
          ${thCase.summary ? `<div class="rationale-box" style="margin-top:10px;margin-bottom:0;"><strong>Kết luận đóng Case:</strong> ${esc(thCase.summary)}</div>` : ''}
        </div>
      `;

      // Section 2: AI Triage
      const mitre = (v.attack_techniques || []).length ? v.attack_techniques.join(', ') : 'Không ghi nhận';
      const missing = (v.missing_info || []).length ? v.missing_info.join(', ') : 'Không có';
      const evIds = (v.evidence_ids || []).length ? v.evidence_ids.join(', ') : 'Không có';
      const sec2 = `
        <div class="section-box">
          <div class="section-title"><span>② Phân tích &amp; Đánh giá của AI (LLM Triage)</span><span class="tag tag-purple">${esc(v.verdict || 'N/A')}</span></div>
          <div class="kv-grid" style="margin-bottom:12px;">
            <div class="kv-item">
              <label>Độ tin cậy (Confidence)</label>
              <div>${confPct}%</div>
              <div class="conf-bar-wrap"><div class="conf-bar" style="width:${confPct}%;"></div></div>
            </div>
            <div class="kv-item"><label>Phân loại (Category)</label><div>${esc(v.category || 'N/A')}</div></div>
            <div class="kv-item"><label>Playbook khuyến nghị</label><div class="mono">${esc(v.recommended_playbook || 'none')}</div></div>
            <div class="kv-item"><label>MITRE ATT&amp;CK</label><div class="mono">${esc(mitre)}</div></div>
            <div class="kv-item"><label>Thông tin còn thiếu</label><div class="text-amber">${esc(missing)}</div></div>
            <div class="kv-item"><label>Evidence IDs</label><div class="mono">${esc(evIds)}</div></div>
          </div>
          <div class="rationale-box" style="margin-bottom:0;"><strong>Lập luận chi tiết (LLM Rationale):</strong>\n${esc(v.rationale || 'Không có')}</div>
        </div>
      `;

      // Section 3: Source Wazuh Events / Raw Evidence
      let sec3Body = '';
      if (ctx && Array.isArray(ctx.events) && ctx.events.length > 0) {
        const rows = ctx.events.map(ev => `
          <tr>
            <td class="mono">${esc(ev.timestamp || '')}</td>
            <td>${esc(ev.host || '')}</td>
            <td class="mono">${esc(ev.rule_id || '')}</td>
            <td>${esc(ev.severity ?? '')}</td>
            <td class="mono">${esc([ev.source_ip, ev.destination_ip].filter(Boolean).join(' → ') || '-')}</td>
            <td class="mono">${esc(ev.user || '-')}</td>
            <td>${esc(ev.rule_description || '')}</td>
          </tr>
        `).join('');
        const rawLogs = ctx.events.map((ev, i) => ev.raw_preview ? `# Event ${i+1}:\n${ev.raw_preview}` : '').filter(Boolean).join('\n\n');
        sec3Body = `
          <div class="text-muted" style="font-size:12px;margin-bottom:6px;">Tổng số sự kiện trong nhóm: <strong>${esc(ctx.event_count || ctx.events.length)}</strong></div>
          <table class="data-table">
            <thead><tr><th>Thời gian</th><th>Host</th><th>Rule</th><th>Sev</th><th>Source → Dest IP</th><th>User</th><th>Mô tả</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
          ${rawLogs ? `<pre class="json-view">${esc(rawLogs)}</pre>` : ''}
        `;
      } else {
        const desc = thCase.description || 'Case này được tạo trước khi bật lưu snapshot log gốc; thông tin tóm tắt đã được hiển thị bên dưới.';
        sec3Body = `
          <div class="rationale-box" style="margin-bottom:0;"><strong>Tóm tắt sự kiện từ TheHive Description:</strong>\n${esc(desc)}</div>
        `;
      }
      const sec3 = `
        <div class="section-box">
          <div class="section-title"><span>③ Dữ liệu sự kiện gốc (Wazuh Events &amp; Evidence)</span></div>
          ${sec3Body}
        </div>
      `;

      // Section 4: Proposal, OPA & Execution
      let sec4 = '';
      if (prop) {
        const ind = prop.indicator || {};
        const asset = prop.asset || {};
        const alertM = prop.alert || {};
        const execObj = d.execution || {};
        sec4 = `
          <div class="section-box">
            <div class="section-title"><span>④ Đề xuất hành động SOAR, Chính sách OPA &amp; Thực thi</span><span class="tag tag-blue mono">${esc(prop.action || '')}</span></div>
            <div class="kv-grid">
              <div class="kv-item"><label>Hành động (Action)</label><div class="mono">${esc(prop.action || 'N/A')}</div></div>
              <div class="kv-item"><label>Mục tiêu (Target)</label><div class="mono">${esc(prop.target || 'N/A')} (${esc(prop.target_type || '')})</div></div>
              <div class="kv-item"><label>Action ID</label><div class="mono">${esc(prop.action_id || 'N/A')}</div></div>
              <div class="kv-item"><label>Blast Radius / TTL</label><div>${esc(prop.blast_radius ?? 'N/A')} / ${esc(prop.ttl_hours ? prop.ttl_hours + ' giờ' : 'Mặc định')}</div></div>
              <div class="kv-item"><label>Hết hạn đề xuất</label><div>${esc(fmtTime(prop.expires_at))} (${esc(fmtRemaining(prop.expires_at, d.server_time))})</div></div>
              <div class="kv-item"><label>Trạng thái phê duyệt</label><div>${esc(d.approval_status || 'N/A')}${d.approved_by ? ' bởi ' + esc(d.approved_by) : ''}</div></div>
              <div class="kv-item"><label>Tín hiệu độc lập / Xác minh IP</label><div>${esc(ind.independent_signals ?? 'N/A')} tín hiệu · src_verified=${esc(ind.src_verified)} · TI độc hại=${esc(ind.ti_sources_malicious ?? 0)}</div></div>
              <div class="kv-item"><label>Tài sản (Asset)</label><div>criticality=${esc(asset.criticality || 'standard')} · privileged=${esc(asset.privileged_account)} · bảo trì=${esc(asset.in_maintenance_window)}</div></div>
              <div class="kv-item"><label>Cảnh báo / Injection</label><div>severity=${esc(alertM.severity ?? 'N/A')} · injection_suspected=${esc(alertM.injection_suspected)}</div></div>
              <div class="kv-item"><label>Trạng thái thực thi</label><div class="mono">${esc(execObj.status || (d.approval_status === 'pending' ? 'Chờ phê duyệt' : 'none'))}</div></div>
            </div>
            ${execObj.detail ? `<pre class="json-view">${esc(JSON.stringify(execObj.detail, null, 2))}</pre>` : ''}
          </div>
        `;
      }

      // Section 5: Cortex Enrichment & TheHive Observables
      const jobs = d.cortex_jobs || [];
      const obs = th.observables || [];
      let cortexHtml = '<div class="text-muted" style="font-size:13px;">Chưa có kết quả Cortex Analyzer cho case này.</div>';
      if (jobs.length) {
        cortexHtml = `
          <table class="data-table">
            <thead><tr><th>Analyzer</th><th>Loại</th><th>Dữ liệu</th><th>Trạng thái</th><th>Taxonomies</th></tr></thead>
            <tbody>${jobs.map(j => `
              <tr>
                <td class="mono">${esc(j.analyzer)}</td>
                <td>${esc(j.data_type)}</td>
                <td class="mono">${esc(j.data)}</td>
                <td><span class="tag ${j.status === 'Success' ? 'tag-green' : 'tag-gray'}">${esc(j.status)}</span></td>
                <td>${esc((j.taxonomies || []).map(t => `${t.namespace}:${t.predicate}=${t.value} (${t.level})`).join('; ') || 'none')}</td>
              </tr>
            `).join('')}</tbody>
          </table>
        `;
      }
      let obsHtml = '';
      if (obs.length) {
        obsHtml = `
          <div style="margin-top:12px;font-size:12px;color:var(--muted);font-weight:700;">THEHIVE OBSERVABLES (${obs.length})</div>
          <table class="data-table">
            <thead><tr><th>Loại</th><th>Giá trị</th><th>IOC</th><th>Tags</th><th>Ghi chú</th></tr></thead>
            <tbody>${obs.map(o => `
              <tr>
                <td>${esc(o.dataType)}</td>
                <td class="mono">${esc(o.data)}</td>
                <td>${o.ioc ? '⚠️ Có' : 'Không'}</td>
                <td>${esc((o.tags || []).join(', '))}</td>
                <td>${esc(o.message)}</td>
              </tr>
            `).join('')}</tbody>
          </table>
        `;
      }
      const sec5 = `
        <div class="section-box">
          <div class="section-title"><span>⑤ Cortex Enrichment &amp; Observables</span></div>
          ${cortexHtml}
          ${obsHtml}
        </div>
      `;

      // Section 6: Tasks, Comments Timeline & Direct Analyst Action
      const tasks = th.tasks || [];
      const comments = th.comments || [];
      const tasksHtml = tasks.length ? `
        <div style="margin-bottom:12px;">
          <div style="font-size:12px;color:var(--muted);font-weight:700;margin-bottom:6px;">TASKS (${tasks.length})</div>
          ${tasks.map(t => `
            <div class="rationale-box" style="margin-bottom:8px;">
              <strong>[${esc(t.status || 'Waiting')}] ${esc(t.title)}</strong> (${esc(t.group || 'General')})\n${esc(t.description)}
            </div>
          `).join('')}
        </div>
      ` : '';

      const commentsHtml = comments.length ? comments.map(c => `
        <div class="timeline-item">
          <div class="timeline-meta"><strong>${esc(c.createdBy || 'system')}</strong> · ${esc(fmtTime(c.createdAt))}</div>
          <div class="timeline-body">${esc(c.message)}</div>
        </div>
      `).join('') : '<div class="text-muted" style="font-size:13px;margin-bottom:12px;">Chưa có ghi chú nào trên Case.</div>';

      const noteForm = d.case_id ? `
        <form onsubmit="submitCaseNote(event, '${esc(d.case_id)}', '${esc(d.group_id)}')" style="margin-top:14px;padding-top:14px;border-top:1px solid #1e293b;">
          <div style="font-size:12.5px;font-weight:700;color:var(--text);margin-bottom:10px;">Cập nhật ghi chú / Đóng Case trực tiếp (đồng bộ sang TheHive)</div>
          <div class="form-row">
            <div class="form-group">
              <label>Quản trị viên ghi nhận</label>
              <input type="text" id="noteAnalyst" value="${esc((state.user && (state.user.display_name + ' (' + state.user.identity + ')')) || 'SOC Admin')}" readonly />
            </div>
            <div class="form-group">
              <label>Cập nhật trạng thái Case</label>
              <select id="noteResolution">
                <option value="">Chỉ thêm ghi chú (giữ nguyên trạng thái)</option>
                <option value="InProgress">Chuyển sang Đang điều tra (InProgress)</option>
                <option value="TruePositive">Đóng Case: Tấn công thật (Resolved - TruePositive)</option>
                <option value="FalsePositive">Đóng Case: Báo động giả (Resolved - FalsePositive)</option>
                <option value="Indeterminate">Đóng Case: Không xác định (Resolved - Indeterminate)</option>
              </select>
            </div>
          </div>
          <div class="form-group">
            <label>Nội dung ghi chú điều tra / Kết luận</label>
            <textarea id="noteText" rows="3" placeholder="Nhập kết quả phân tích, bằng chứng đã xác minh hoặc hành động đã thực hiện..."></textarea>
          </div>
          <div class="alert-box alert-error" id="noteError"></div>
          <div class="alert-box alert-success" id="noteSuccess"></div>
          <div class="modal-actions" style="margin-top:8px;">
            <button type="submit" class="btn btn-primary" id="btnSaveNote">Lưu ghi chú / Cập nhật Case</button>
          </div>
        </form>
      ` : '';

      const sec6 = `
        <div class="section-box">
          <div class="section-title"><span>⑥ Tasks, Lịch sử xử lý (Comments) &amp; Cập nhật Case</span></div>
          ${tasksHtml}
          <div style="font-size:12px;color:var(--muted);font-weight:700;margin-bottom:6px;">LỊCH SỬ GHI CHÚ (${comments.length})</div>
          ${commentsHtml}
          ${noteForm}
        </div>
      `;

      const rawJsonSection = `
        <details style="margin-top:8px;">
          <summary>Xem dữ liệu JSON gốc (dành cho kỹ sư kiểm tra kỹ thuật)</summary>
          <pre class="json-view">${esc(JSON.stringify(d, null, 2))}</pre>
        </details>
      `;

      document.getElementById('detailContent').innerHTML = sec1 + sec2 + sec3 + sec4 + sec5 + sec6 + rawJsonSection;
    }

    async function submitCaseNote(evt, caseId, groupId) {
      evt.preventDefault();
      const errBox = document.getElementById('noteError');
      const okBox = document.getElementById('noteSuccess');
      const btn = document.getElementById('btnSaveNote');
      errBox.style.display = 'none';
      okBox.style.display = 'none';
      const note = document.getElementById('noteText').value.trim();
      const resolution = document.getElementById('noteResolution').value;
      const analyst = document.getElementById('noteAnalyst').value.trim() || 'SOC Analyst';
      if (!note && !resolution) {
        errBox.textContent = 'Vui lòng nhập ghi chú hoặc chọn trạng thái cập nhật.';
        errBox.style.display = 'block';
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Đang lưu...';
      try {
        const res = await fetch('/api/ui/case-note', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-SOC-CSRF': state.csrfToken },
          body: JSON.stringify({ case_id: caseId, analyst, note, resolution }),
        });
        if (res.status === 401) {
          showLoginGate('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.');
          return;
        }
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.message || body.error || ('HTTP ' + res.status));
        okBox.textContent = 'Đã cập nhật Case thành công!';
        okBox.style.display = 'block';
        await loadCases();
        await openFullDetail(groupId);
      } catch (err) {
        errBox.textContent = 'Lỗi cập nhật: ' + err.message;
        errBox.style.display = 'block';
        btn.disabled = false;
        btn.textContent = 'Lưu ghi chú / Cập nhật Case';
      }
    }

    function openDecisionModal(groupId, actionId, decision) {
      const item = (state.data.await_approval || []).find(x => x.group_id === groupId);
      document.getElementById('fGroupId').value = groupId;
      document.getElementById('fActionId').value = actionId;
      document.getElementById('fDecision').value = decision;
      document.getElementById('fPassword').value = '';

      const isApprove = decision === 'approved';
      document.getElementById('modalTitle').textContent = isApprove ? '✅ Xác nhận PHÊ DUYỆT hành động SOAR' : '❌ Xác nhận TỪ CHỐI hành động SOAR';
      const submitBtn = document.getElementById('btnSubmitDecision');
      submitBtn.textContent = isApprove ? 'Ký duyệt & Thực thi' : 'Xác nhận Từ chối';
      submitBtn.className = 'btn ' + (isApprove ? 'btn-approve' : 'btn-reject');
      submitBtn.disabled = false;

      const adminLabel = (state.user && `${state.user.display_name} (${state.user.identity})`) || 'Admin';
      document.getElementById('modalSummary').innerHTML = `
        <div><strong>Người phê duyệt:</strong> <span class="text-green">${esc(adminLabel)}</span></div>
        <div><strong>Sự cố:</strong> ${esc(item?.title || '')}</div>
        <div><strong>Hành động:</strong> <span class="mono">${esc(item?.action || '')}</span></div>
        <div><strong>Mục tiêu (Target):</strong> <span class="mono">${esc(item?.target || '')}</span></div>
        <div><strong>Case ID:</strong> <span class="mono">${esc(item?.case_id || '')}</span></div>
        <div><strong>Action ID:</strong> <span class="mono">${esc(actionId)}</span></div>
      `;
      document.getElementById('modalError').style.display = 'none';
      document.getElementById('modalSuccess').style.display = 'none';
      document.getElementById('decisionModal').classList.add('open');
      setTimeout(() => submitBtn.focus(), 60);
    }

    function closeDecisionModal() {
      document.getElementById('decisionModal').classList.remove('open');
      const pw = document.getElementById('fPassword');
      if (pw) pw.value = '';
    }

    async function submitDecision(evt) {
      evt.preventDefault();
      const errBox = document.getElementById('modalError');
      const okBox = document.getElementById('modalSuccess');
      const btn = document.getElementById('btnSubmitDecision');
      errBox.style.display = 'none';
      okBox.style.display = 'none';
      btn.disabled = true;
      const oldText = btn.textContent;
      btn.textContent = 'Đang thực thi...';

      try {
        const payload = {
          group_id: document.getElementById('fGroupId').value,
          action_id: document.getElementById('fActionId').value,
          decision: document.getElementById('fDecision').value,
          password: document.getElementById('fPassword').value,
        };
        const res = await fetch('/api/ui/decide', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-SOC-CSRF': state.csrfToken },
          body: JSON.stringify(payload),
        });
        if (res.status === 401) {
          showLoginGate('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.');
          return;
        }
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.message || body.error || ('HTTP ' + res.status));
        const execStatus = body.execution ? body.execution.status : 'rejected_by_user';
        okBox.textContent = `Thành công! Quyết định: ${body.decision} bởi ${body.approved_by} | Trạng thái thực thi: ${execStatus}`;
        okBox.style.display = 'block';
        document.getElementById('fPassword').value = '';
        await loadCases();
        if (state.activeDetailGroupId === payload.group_id && document.getElementById('detailModal').classList.contains('open')) {
          await openFullDetail(payload.group_id);
        }
        setTimeout(() => closeDecisionModal(), 1200);
      } catch (err) {
        errBox.textContent = 'Không thể hoàn tất: ' + err.message;
        errBox.style.display = 'block';
        btn.disabled = false;
        btn.textContent = oldText;
      }
    }

    function closeDetailModal() {
      document.getElementById('detailModal').classList.remove('open');
      state.activeDetailGroupId = null;
    }

    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') { closeDecisionModal(); closeDetailModal(); }
    });

    checkSessionBoot();
  </script>
</body>
</html>
"""
