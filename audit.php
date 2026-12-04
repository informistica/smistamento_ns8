<?php
require_once __DIR__ . '/config.php';
$user = requireAdmin();

// ── Filtri ────────────────────────────────────────────────────
$filterUser   = trim($_GET['user']   ?? '');
$filterAction = trim($_GET['action'] ?? '');
$filterDate   = trim($_GET['date']   ?? '');
$page         = max(1, (int)($_GET['page'] ?? 1));
$perPage      = 50;
$offset       = ($page - 1) * $perPage;

// ── Query ─────────────────────────────────────────────────────
$where  = ['1=1'];
$params = [];

if ($filterUser) {
    $where[]  = 'username = ?';
    $params[] = $filterUser;
}
if ($filterAction) {
    $where[]  = 'action = ?';
    $params[] = $filterAction;
}
if ($filterDate) {
    $where[]  = 'DATE(created_at) = ?';
    $params[] = $filterDate;
}

$whereStr = implode(' AND ', $where);

$total = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE $whereStr");
$total->execute($params);
$totalRows = (int)$total->fetchColumn();
$totalPages = max(1, (int)ceil($totalRows / $perPage));

$st = db()->prepare("SELECT * FROM audit_log WHERE $whereStr ORDER BY created_at DESC LIMIT $perPage OFFSET $offset");
$st->execute($params);
$logs = $st->fetchAll();

// Liste per i filtri
$allUsers   = db()->query("SELECT DISTINCT username FROM audit_log ORDER BY username")->fetchAll(PDO::FETCH_COLUMN);
$allActions = db()->query("SELECT DISTINCT action   FROM audit_log ORDER BY action")->fetchAll(PDO::FETCH_COLUMN);

$actionLabels = [
    'login'                => '🔐 Login',
    'logout'               => '🚪 Logout',
    'rule_toggle'          => '🔄 Toggle regola',
    'rule_delete'          => '🗑 Elimina regola',
    'user_save'            => '👤 Salva utente',
    'user_delete'          => '🗑 Elimina utente',
    'perms_save'           => '🔑 Salva permessi',
    'settings_save'        => '⚙️ Impostazioni',
    'ip_restriction_save'  => '🌐 Restrizione IP',
    'change_password'      => '🔒 Cambio password',
    'fw_connect'           => '🔌 Connessione FW',
    'login_fail'           => '⛔ Login fallito',
    'login_fail'           => '⚠️ Login fallito',
];

$actionColors = [
    'login'               => '#22c55e',
    'logout'              => '#6b7280',
    'rule_toggle'         => '#3b82f6',
    'rule_delete'         => '#ef4444',
    'user_save'           => '#a855f7',
    'user_delete'         => '#ef4444',
    'perms_save'          => '#f97316',
    'settings_save'       => '#eab308',
    'ip_restriction_save' => '#06b6d4',
    'change_password'     => '#f97316',
    'fw_connect'          => '#22c55e',
    'login_fail'          => '#ef4444',
];
?>
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= portalTitle() ?> — Audit Log</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style><?php include __DIR__ . '/style.php'; ?>
.log-row:hover td { background: #0f1520 !important; }
</style>
</head>
<body>
<?php include __DIR__ . '/nav.php'; ?>
<div class="container">

<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">
  <h2 style="font-size:18px;font-weight:800;color:#f9fafb">📋 Audit Log</h2>
  <div style="font-size:12px;color:#4b5563"><?= $totalRows ?> eventi registrati</div>
</div>

<!-- Filtri -->
<div style="display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap;align-items:flex-end">
  <form method="GET" style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;flex:1">
    <label class="field-label" style="min-width:140px">Utente
      <select name="user" style="width:100%">
        <option value="">Tutti gli utenti</option>
        <?php foreach ($allUsers as $u): ?>
          <option value="<?= htmlspecialchars($u) ?>" <?= $filterUser===$u?'selected':'' ?>><?= htmlspecialchars($u) ?></option>
        <?php endforeach ?>
      </select>
    </label>
    <label class="field-label" style="min-width:160px">Azione
      <select name="action" style="width:100%">
        <option value="">Tutte le azioni</option>
        <?php foreach ($allActions as $a): ?>
          <option value="<?= htmlspecialchars($a) ?>" <?= $filterAction===$a?'selected':'' ?>>
            <?= htmlspecialchars($actionLabels[$a] ?? $a) ?>
          </option>
        <?php endforeach ?>
      </select>
    </label>
    <label class="field-label" style="min-width:140px">Data
      <input type="date" name="date" value="<?= htmlspecialchars($filterDate) ?>" style="width:100%">
    </label>
    <button type="submit" class="btn btn-primary btn-sm">🔍 Filtra</button>
    <?php if ($filterUser||$filterAction||$filterDate): ?>
      <a href="audit.php" class="btn btn-ghost btn-sm">✕ Reset</a>
    <?php endif ?>
  </form>
  <a href="actions/audit_export.php?user=<?= urlencode($filterUser) ?>&action=<?= urlencode($filterAction) ?>&date=<?= urlencode($filterDate) ?>"
     class="btn btn-ghost btn-sm">⬇ Esporta CSV</a>
</div>

<!-- Tabella -->
<div class="table-wrap">
<table>
  <thead>
    <tr>
      <th style="width:150px">Data/Ora</th>
      <th style="width:100px">Utente</th>
      <th style="width:140px">Azione</th>
      <th style="width:160px">Target</th>
      <th>Dettaglio</th>
      <th style="width:120px">IP</th>
    </tr>
  </thead>
  <tbody>
    <?php if (empty($logs)): ?>
      <tr><td colspan="6" style="text-align:center;color:#374151;padding:40px">Nessun evento trovato</td></tr>
    <?php else: ?>
      <?php foreach ($logs as $log):
        $color = $actionColors[$log['action']] ?? '#6b7280';
        $label = $actionLabels[$log['action']] ?? $log['action'];
      ?>
      <tr class="log-row">
        <td style="font-size:11px;color:#6b7280;white-space:nowrap"><?= htmlspecialchars($log['created_at']) ?></td>
        <td>
          <span style="font-size:12px;font-weight:600;color:#e5e7eb"><?= htmlspecialchars($log['username'] ?: '—') ?></span>
        </td>
        <td>
          <span class="badge" style="background:<?= $color ?>22;color:<?= $color ?>;border:1px solid <?= $color ?>44;white-space:nowrap">
            <?= htmlspecialchars($label) ?>
          </span>
        </td>
        <td style="font-size:11px;color:#9ca3af;word-break:break-all"><?= htmlspecialchars($log['target']) ?></td>
        <td style="font-size:12px;color:#d1d5db"><?= htmlspecialchars($log['detail']) ?></td>
        <td style="font-size:11px;color:#6b7280;font-family:monospace"><?= htmlspecialchars($log['ip']) ?></td>
      </tr>
      <?php endforeach ?>
    <?php endif ?>
  </tbody>
</table>
</div>

<!-- Paginazione -->
<?php if ($totalPages > 1): ?>
<div style="display:flex;align-items:center;justify-content:center;gap:8px;margin-top:16px">
  <?php if ($page > 1): ?>
    <a href="?page=<?= $page-1 ?>&user=<?= urlencode($filterUser) ?>&action=<?= urlencode($filterAction) ?>&date=<?= urlencode($filterDate) ?>" class="btn btn-ghost btn-sm">← Prec</a>
  <?php endif ?>
  <span style="font-size:12px;color:#6b7280">Pagina <?= $page ?> di <?= $totalPages ?> (<?= $totalRows ?> eventi)</span>
  <?php if ($page < $totalPages): ?>
    <a href="?page=<?= $page+1 ?>&user=<?= urlencode($filterUser) ?>&action=<?= urlencode($filterAction) ?>&date=<?= urlencode($filterDate) ?>" class="btn btn-ghost btn-sm">Succ →</a>
  <?php endif ?>
</div>
<?php endif ?>

</div>
</body>
</html>
