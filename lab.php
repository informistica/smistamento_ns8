<?php
require_once __DIR__ . '/config.php';
$user = requireLogin();

$ruleId = trim($_GET['rule'] ?? '');
$msgOk  = flash('ok');
$msgErr = flash('err');
$isAdmin = isAdmin($user);

if (!labsTableExists()) {
    flash('err', 'Tabella labs assente. Applica schema.sql sul database del portale.');
    header('Location: index.php');
    exit;
}

$lab = $ruleId !== '' ? getLab($ruleId) : null;
if (!$lab) {
    flash('err', 'Laboratorio non trovato o non registrato');
    header('Location: index.php');
    exit;
}

// Permessi: can_view per aprire, can_toggle per i comandi
$canView = $isAdmin;
$canToggle = $isAdmin;
if (!$isAdmin) {
    $st = db()->prepare("SELECT can_view, can_toggle FROM permissions WHERE user_id=? AND rule_id=?");
    $st->execute([$user['id'], $ruleId]);
    $p = $st->fetch();
    $canView   = $p && (int)$p['can_view'] === 1;
    $canToggle = $p && (int)$p['can_toggle'] === 1;
}
if (!$canView) {
    flash('err', 'Non hai il permesso di visualizzare questo laboratorio');
    header('Location: index.php');
    exit;
}

$fwHost  = getSetting('fw_host');
$fwToken = getFwToken();
if ($fwHost && !$fwToken) $fwToken = tryRenewFwToken();

$migrated = (int)$lab['migrated'] === 1;
$pcs = [];
$rule = null;
$ruleEnabled = false;
$blockedMacs = [];
$fwError = null;
$align = null;

if ($fwHost && $fwToken) {
    try {
        $rule = nethFindForwardRule($fwHost, $fwToken, $ruleId);
        $ruleEnabled = (bool)($rule['enabled'] ?? false);
        $align = labDbFirewallAlignment($lab, $rule);
        if ($migrated) {
            // Stato: se spenta → nessuno bloccato; se attiva → MAC reali in lista
            $blockedMacs = $ruleEnabled ? realSrcMacs($rule['src_mac'] ?? []) : [];
        }
        $pcs = resolveLabPcs($fwHost, $fwToken, $lab['hostset_id']);
    } catch (Exception $e) {
        $fwError = $e->getMessage();
    }
}
$misaligned = $align && !empty($align['misaligned']);
$alignInvalid = $align && !empty($align['invalid']);

$blockedCount = count($blockedMacs);
$totalPcs = count($pcs);
$csrf = isset($_SESSION['csrf']) ? $_SESSION['csrf'] : ($_SESSION['csrf'] = bin2hex(random_bytes(16)));
?>

<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= portalTitle() ?> — <?= htmlspecialchars($lab['name']) ?></title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style><?php include __DIR__ . '/style.php'; ?></style>
</head>
<body>
<?php include __DIR__ . '/nav.php'; ?>
<div class="container">

  <div style="margin-bottom:16px">
    <a href="index.php" class="btn btn-ghost btn-sm">← Regole</a>
  </div>

  <?php if ($msgOk): ?><div class="alert alert-ok">✅ <?= htmlspecialchars($msgOk) ?></div><?php endif ?>
  <?php if ($msgErr): ?><div class="alert alert-err">❌ <?= htmlspecialchars($msgErr) ?></div><?php endif ?>
  <?php if ($fwError): ?><div class="alert alert-err">❌ <?= htmlspecialchars($fwError) ?></div><?php endif ?>
  <?php if ($misaligned && $align): ?>
    <div class="alert alert-warn">
      ⚠️ <?= htmlspecialchars($align['message']) ?>
      <?php if ($isAdmin && !$alignInvalid): ?>
        <form method="POST" action="actions/lab_pc.php" style="display:inline;margin-left:12px"
              onsubmit="return confirm('Allineare il database allo stato attuale del firewall?\nNon verrà scritta alcuna modifica sul firewall.')">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
          <input type="hidden" name="rule_id" value="<?= htmlspecialchars($ruleId) ?>">
          <input type="hidden" name="op" value="realign">
          <button type="submit" class="btn btn-ghost btn-sm">🔄 Riallinea DB ← firewall</button>
        </form>
      <?php elseif ($isAdmin && $alignInvalid): ?>
        <div style="margin-top:8px;font-size:12px">Stato firewall non valido: controlla a mano su NethSecurity prima di riallineare.</div>
      <?php endif ?>
    </div>
  <?php endif ?>

  <div class="card">
    <div class="card-header">
      <div>
        <strong><?= htmlspecialchars($lab['name']) ?></strong>
        <div style="font-size:11px;color:#4b5563;margin-top:4px">
          <?= htmlspecialchars($ruleId) ?>
          <?php if ($lab['hostset_id']): ?>
            · host set <?= htmlspecialchars($lab['hostset_id']) ?>
          <?php endif ?>
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <?php if ($migrated): ?>
          <span class="badge" style="background:#22c55e22;color:#22c55e;border:1px solid #22c55e44">Controllo MAC</span>
          <?php if ($ruleEnabled): ?>
            <span class="badge" style="background:#ef444422;color:#ef4444;border:1px solid #ef444444"><?= $blockedCount ?> bloccati</span>
          <?php else: ?>
            <span class="badge" style="background:#6b728022;color:#9ca3af;border:1px solid #6b728044">Nessun PC bloccato</span>
          <?php endif ?>
        <?php else: ?>
          <span class="badge" style="background:#f9731622;color:#f97316;border:1px solid #f9731644">Host set (non migrato)</span>
        <?php endif ?>
      </div>
    </div>
    <div class="card-body">

      <?php if (!$fwHost || !$fwToken): ?>
        <div class="alert alert-warn">Firewall non connesso. Contatta un amministratore.</div>
      <?php else: ?>

        <div class="toolbar" style="margin-bottom:20px">
          <?php if ($migrated && $canToggle): ?>
            <form method="POST" action="actions/lab_pc.php" style="display:inline"
                  onsubmit="return confirm('Bloccare tutti i PC di questo laboratorio?')">
              <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
              <input type="hidden" name="rule_id" value="<?= htmlspecialchars($ruleId) ?>">
              <input type="hidden" name="op" value="block_all">
              <button type="submit" class="btn btn-danger">🚫 Blocca tutti</button>
            </form>
            <form method="POST" action="actions/lab_pc.php" style="display:inline"
                  onsubmit="return confirm('Sbloccare tutti i PC di questo laboratorio?')">
              <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
              <input type="hidden" name="rule_id" value="<?= htmlspecialchars($ruleId) ?>">
              <input type="hidden" name="op" value="unblock_all">
              <button type="submit" class="btn btn-primary">✅ Sblocca tutti</button>
            </form>
          <?php elseif ($migrated && !$canToggle): ?>
            <div class="alert alert-warn" style="margin:0">Puoi vedere lo stato; non hai il permesso di modificare.</div>
          <?php endif ?>

          <?php if ($isAdmin): ?>
            <?php if (!$migrated): ?>
              <form method="POST" action="actions/lab_pc.php" style="display:inline"
                    onsubmit="return confirm('Migrare questo laboratorio al controllo MAC?\nLa regola resterà disattivata.')">
                <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
                <input type="hidden" name="rule_id" value="<?= htmlspecialchars($ruleId) ?>">
                <input type="hidden" name="op" value="migrate">
                <button type="submit" class="btn btn-ghost">🔧 Passa al controllo MAC</button>
              </form>
            <?php else: ?>
              <form method="POST" action="actions/lab_pc.php" style="display:inline"
                    onsubmit="return confirm('Ripristinare la regola originale?\nResterà disattivata.')">
                <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
                <input type="hidden" name="rule_id" value="<?= htmlspecialchars($ruleId) ?>">
                <input type="hidden" name="op" value="restore">
                <button type="submit" class="btn btn-ghost">↩️ Ripristina regola originale</button>
              </form>
            <?php endif ?>
          <?php endif ?>

          <div style="flex:1"></div>
          <span style="font-size:12px;color:#4b5563"><?= $totalPcs ?> PC</span>
        </div>

        <?php if (!$migrated): ?>
          <div class="alert alert-warn">
            Il laboratorio usa ancora l'host set. I selettori sono disabilitati finché un Super Admin
            non passa al controllo MAC.
          </div>
        <?php endif ?>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>PC</th>
                <th>IP</th>
                <th>MAC</th>
                <th>Stato</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
            <?php if (empty($pcs)): ?>
              <tr><td colspan="5" style="text-align:center;color:#374151;padding:40px">Nessun PC trovato nell'host set</td></tr>
            <?php else: ?>
              <?php foreach ($pcs as $pc):
                $isBlocked = $migrated && in_array($pc['mac'], $blockedMacs, true);
              ?>
              <tr class="<?= $isBlocked ? 'disabled-row' : '' ?>">
                <td style="font-weight:600;color:#e5e7eb"><?= htmlspecialchars($pc['name']) ?></td>
                <td style="font-size:12px;color:#9ca3af"><?= htmlspecialchars($pc['ip']) ?></td>
                <td style="font-size:11px;color:#6b7280;font-family:monospace"><?= htmlspecialchars($pc['mac']) ?></td>
                <td>
                  <?php if (!$migrated): ?>
                    <span style="color:#4b5563;font-size:12px">—</span>
                  <?php elseif ($isBlocked): ?>
                    <span class="badge" style="background:#ef444422;color:#ef4444;border:1px solid #ef444444">Bloccato</span>
                  <?php else: ?>
                    <span class="badge" style="background:#22c55e22;color:#22c55e;border:1px solid #22c55e44">Libero</span>
                  <?php endif ?>
                </td>
                <td>
                  <?php if ($migrated && $canToggle): ?>
                    <form method="POST" action="actions/lab_pc.php" style="display:inline">
                      <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
                      <input type="hidden" name="rule_id" value="<?= htmlspecialchars($ruleId) ?>">
                      <input type="hidden" name="mac" value="<?= htmlspecialchars($pc['mac']) ?>">
                      <input type="hidden" name="op" value="<?= $isBlocked ? 'unblock' : 'block' ?>">
                      <button type="submit" class="toggle <?= $isBlocked ? 'toggle-on' : 'toggle-off' ?>"
                              title="<?= $isBlocked ? 'Sblocca' : 'Blocca' ?>"></button>
                    </form>
                  <?php elseif ($migrated): ?>
                    <span class="toggle <?= $isBlocked ? 'toggle-on' : 'toggle-off' ?>" style="opacity:.4;cursor:not-allowed"></span>
                  <?php else: ?>
                    <span class="toggle toggle-off" style="opacity:.25;cursor:not-allowed"></span>
                  <?php endif ?>
                </td>
              </tr>
              <?php endforeach ?>
            <?php endif ?>
            </tbody>
          </table>
        </div>

      <?php endif ?>
    </div>
  </div>

</div>
</body>
</html>
