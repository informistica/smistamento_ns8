*{box-sizing:border-box;margin:0;padding:0}
body{background:#060c14;color:#e5e7eb;font-family:'Inter',sans-serif;font-size:14px}
a{color:#3b82f6;text-decoration:none}
a:hover{text-decoration:underline}

/* Nav */
.nav{background:#0d1117;border-bottom:1px solid #1f2937;padding:0 24px;display:flex;align-items:center;height:54px;position:sticky;top:0;z-index:50;gap:0}
.nav-brand{display:flex;align-items:center;gap:10px;margin-right:28px}
.nav-logo{width:30px;height:30px;border-radius:6px;background:linear-gradient(135deg,#1d4ed8,#3b82f6);display:flex;align-items:center;justify-content:center;font-size:16px;box-shadow:0 0 12px #3b82f666;flex-shrink:0}
.nav-title{font-weight:800;font-size:14px;color:#f9fafb}
.nav-sub{font-size:9px;color:#374151}
.nav-link{background:none;border:none;cursor:pointer;padding:0 14px;height:54px;font-size:12px;font-weight:700;font-family:'Inter',sans-serif;color:#4b5563;border-bottom:2px solid transparent;transition:all .15s;text-decoration:none;display:flex;align-items:center}
.nav-link:hover{color:#9ca3af;text-decoration:none}
.nav-link.active{color:#f9fafb;border-bottom-color:#3b82f6}
.nav-right{margin-left:auto;display:flex;align-items:center;gap:8px}
.nav-user{display:flex;align-items:center;gap:6px;padding:3px 10px;background:#0a0e17;border:1px solid #1f2937;border-radius:20px}
.nav-user span{font-size:11px;color:#9ca3af}

/* Container */
.container{padding:24px;max-width:1440px;margin:0 auto}

/* Stats */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}
.stat{background:#0d1117;border:1px solid #1f2937;border-left:3px solid #3b82f6;border-radius:8px;padding:12px 16px}
.stat-n{font-size:26px;font-weight:800;line-height:1}
.stat-l{font-size:10px;color:#4b5563;margin-top:3px;text-transform:uppercase;letter-spacing:0.08em}

/* Cards */
.card{background:#0d1117;border:1px solid #1f2937;border-radius:10px;overflow:hidden;margin-bottom:20px}
.card-header{padding:16px 20px;border-bottom:1px solid #1f2937;background:#060c14;display:flex;align-items:center;justify-content:space-between}
.card-header strong{font-size:14px;color:#f9fafb}
.card-body{padding:20px}
.card-section{padding:20px;border-bottom:1px solid #1f2937}
.card-section:last-child{border-bottom:none}

/* Section header */
.section-head{display:flex;align-items:center;gap:8px;margin-bottom:16px}
.section-head h3{font-size:13px;font-weight:700;color:#f9fafb}
.section-head .badge-admin{font-size:10px;color:#f97316;background:#f9731622;border:1px solid #f9731633;border-radius:3px;padding:2px 8px;font-weight:700}

/* Alerts */
.alert{padding:10px 14px;border-radius:6px;font-size:12px;margin-bottom:16px}
.alert-ok{background:#0a1a0a;border:1px solid #22c55e33;color:#86efac}
.alert-err{background:#1c0a0a;border:1px solid #ef444433;color:#fca5a5}
.alert-warn{background:#1c1408;border:1px solid #f9731633;color:#f97316}

/* Buttons */
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 16px;border:none;border-radius:5px;font-size:13px;font-weight:700;cursor:pointer;font-family:'Inter',sans-serif;text-decoration:none;transition:opacity .15s}
.btn:hover{opacity:.85;text-decoration:none}
.btn-primary{background:#3b82f6;color:#fff}
.btn-danger{background:#ef4444;color:#fff}
.btn-ghost{background:transparent;border:1px solid #374151;color:#9ca3af}
.btn-sm{padding:5px 12px;font-size:12px}
.btn-icon{background:none;border:none;cursor:pointer;font-size:14px;padding:2px;color:#ef4444}
.btn-icon:hover{opacity:.7}

/* Forms */
.field-label{display:flex;flex-direction:column;gap:5px;font-size:11px;font-weight:700;color:#6b7280;letter-spacing:0.06em;text-transform:uppercase}
.field-hint{font-size:10px;color:#374151;text-transform:none;letter-spacing:0;font-weight:400}
input[type=text],input[type=password],input[type=email],input[type=number],select,textarea{
  width:100%;padding:8px 10px;background:#060c14;border:1px solid #1f2937;
  border-radius:5px;color:#f9fafb;font-size:13px;font-family:'Inter',sans-serif;outline:none}
input:focus,select:focus,textarea:focus{border-color:#3b82f6}
input[readonly]{color:#6b7280;cursor:default}
select option{background:#111827}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.grid-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}
.grid-4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}

/* Toggle switch */
.toggle{display:inline-block;width:36px;height:20px;border-radius:10px;position:relative;border:none;cursor:pointer;transition:background .2s;flex-shrink:0}
.toggle::after{content:'';position:absolute;top:3px;width:14px;height:14px;border-radius:50%;background:#fff;transition:left .2s;box-shadow:0 1px 3px #0008}
.toggle-on{background:#22c55e;box-shadow:0 0 8px #22c55e66}
.toggle-on::after{left:19px}
.toggle-off{background:#374151}
.toggle-off::after{left:3px}

/* Badges */
.badge{display:inline-flex;align-items:center;padding:1px 6px;border-radius:3px;font-size:10px;font-weight:700}
.role-superadmin{background:#f9731622;color:#f97316;border:1px solid #f9731644}
.role-operator{background:#3b82f622;color:#3b82f6;border:1px solid #3b82f644}
.role-viewer{background:#6b728022;color:#6b7280;border:1px solid #6b728044}

/* Avatar */
.avatar{border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:800;flex-shrink:0}

/* Status dot */
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;flex-shrink:0}
.dot-ok{background:#22c55e;box-shadow:0 0 6px #22c55e}
.dot-err{background:#ef4444;box-shadow:0 0 6px #ef4444}

/* Table */
.toolbar{display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.table-wrap{background:#0d1117;border:1px solid #1f2937;border-radius:8px;overflow:auto}
table{width:100%;border-collapse:collapse;min-width:700px}
thead tr{background:#060c14}
th{padding:8px 12px;font-size:10px;font-weight:700;color:#4b5563;text-transform:uppercase;letter-spacing:0.08em;text-align:left;white-space:nowrap}
td{padding:10px 12px;border-top:1px solid #111827;vertical-align:middle}
tr.disabled-row{opacity:.6;background:#0a0e17}
tr.rule-row:hover td{background:#0f1520}

/* Permissions checkboxes */
.perm-grid{display:grid;grid-template-columns:1fr 80px 80px 90px 70px 48px;align-items:center}
.perm-check{width:18px;height:18px;border-radius:3px;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:all .15s;border:1.5px solid #374151;background:transparent;font-size:11px;font-weight:900;color:#fff;margin:auto}
.perm-check.checked{background:#3b82f6;border-color:#3b82f6;box-shadow:0 0 6px #3b82f666}
.perm-check.all-checked{background:#f97316;border-color:#f97316}
.perm-check.all-checked.checked{background:#f97316;border-color:#f97316}

/* No connection */
.no-conn{padding:48px 24px;display:flex;flex-direction:column;align-items:center;gap:16px;text-align:center}
.no-conn-title{font-size:20px;font-weight:800;color:#f9fafb}
.no-conn-sub{font-size:13px;color:#6b7280;max-width:420px;line-height:1.7}

/* Users list */
.user-row{background:#0d1117;border:1px solid #1f2937;border-radius:8px;padding:14px 20px;display:flex;align-items:center;gap:16px;margin-bottom:10px}

/* Responsive */
@media(max-width:768px){
  .stats{grid-template-columns:repeat(2,1fr)}
  .grid-3,.grid-4{grid-template-columns:1fr}
}
