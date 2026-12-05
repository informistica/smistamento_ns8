<?php
require_once __DIR__ . '/config.php';
$user = requireLogin();

// ── Token firewall ───────────────────────────────────────────
$fwHost  = getSetting('fw_host');
$fwToken = getFwToken();
$rules   = [];
$fwError = null;

// Se il token manca (es. fu cancellato dopo un errore precedente)
// ma ci sono credenziali salvate, tenta il rinnovo subito
if ($fwHost && !$fwToken) {
    $fwToken = tryRenewFwToken();
}

if ($fwHost && $fwToken) {
    try {
        $rules = nethListRules($fwHost, $fwToken);
        // Dopo nethListRules il token potrebbe essere stato rinnovato
        // internamente — aggiorna la variabile locale
        $fwToken = getFwToken() ?: $fwToken;
    } catch (Exception $e) {
        $fwError = $e->getMessage();
        // Se anche il rinnovo automatico ha fallito, pulisci il token
        clearFwToken();
        $fwToken = null;
    }
}

// ── Permessi utente corrente ──────────────────────────────────
$myPerms = [];
if (!isAdmin($user)) {
    $st = db()->prepare("SELECT rule_id, can_view, can_edit, can_toggle, can_delete FROM permissions WHERE user_id=?");
    $st->execute([$user['id']]);
    foreach ($st->fetchAll() as $p) {
        $perms = [];
        if ($p['can_view'])   $perms[] = 'view';
        if ($p['can_edit'])   $perms[] = 'edit';
        if ($p['can_toggle']) $perms[] = 'toggle';
        if ($p['can_delete']) $perms[] = 'delete';
        $myPerms[$p['rule_id']] = $perms;
    }
    // Filtra regole visibili
    $rules = array_filter($rules, function($r) use ($myPerms) { $rid = isset($r['id']) ? $r['id'] : ''; return !empty($myPerms[$rid]) && in_array('view', $myPerms[$rid]); });
}

function canDo(array $myPerms, bool $isAdmin, string $ruleId, string $action): bool {
    if ($isAdmin) return true;
    return in_array($action, $myPerms[$ruleId] ?? []);
}

$isAdmin  = isAdmin($user);
$msgOk    = flash('ok');
$msgErr   = flash('err');

// Laboratori registrati (tabella labs)
$labIds = [];
$labsTableOk = labsTableExists();
if ($labsTableOk) {
    $labIds = labRuleIds();
}

// Forward Drop-Lab non ancora in labs → pulsante registrazione (solo admin)
$unregisteredDropLabs = 0;
if ($isAdmin && $labsTableOk && $fwHost && $fwToken) {
    foreach ($rules as $r) {
        $n = $r['name'] ?? '';
        $i = $r['id'] ?? '';
        if ($i !== '' && strpos($n, LAB_NAME_PREFIX) === 0 && !in_array($i, $labIds, true)) {
            $unregisteredDropLabs++;
        }
    }
}

$csrf = isset($_SESSION['csrf']) ? $_SESSION['csrf'] : ($_SESSION['csrf'] = bin2hex(random_bytes(16)));

// Statistiche
$total   = count($rules);
$enabled = count(array_filter($rules, function($r) { return (bool)(isset($r['enabled']) ? $r['enabled'] : true); }));
$accept  = count(array_filter($rules, function($r) { return strtoupper(isset($r['target']) ? $r['target'] : '') === 'ACCEPT'; }));
$drop    = count(array_filter($rules, function($r) { return in_array(strtoupper(isset($r['target']) ? $r['target'] : ''), array('DROP','REJECT')); }));
?>
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= portalTitle() ?></title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
<?php include __DIR__ . '/style.php'; ?>
</style>
</head>
<body>
<?php include __DIR__ . '/nav.php'; ?>

<div class="container">

<?php if ($msgOk): ?><div class="alert alert-ok">✅ <?= htmlspecialchars($msgOk) ?></div><?php endif ?>
<?php if ($msgErr): ?><div class="alert alert-err">❌ <?= htmlspecialchars($msgErr) ?></div><?php endif ?>
<?php if ($isAdmin && !$labsTableOk): ?>
  <div class="alert alert-warn">⚠️ Tabella <code>labs</code> assente. Applica <code>schema.sql</code> sul database del portale per abilitare il controllo dei laboratori.</div>
<?php endif ?>

<!-- Stats -->
<div class="stats">
  <div class="stat" style="border-left-color:#3b82f6"><div class="stat-n" style="color:#3b82f6"><?= $total ?></div><div class="stat-l">Regole Totali</div></div>
  <div class="stat" style="border-left-color:#22c55e"><div class="stat-n" style="color:#22c55e"><?= $enabled ?></div><div class="stat-l">Abilitate</div></div>
  <div class="stat" style="border-left-color:#22c55e"><div class="stat-n" style="color:#22c55e"><?= $accept ?></div><div class="stat-l">ACCEPT</div></div>
  <div class="stat" style="border-left-color:#ef4444"><div class="stat-n" style="color:#ef4444"><?= $drop ?></div><div class="stat-l">DROP/REJECT</div></div>
</div>

<?php if (!$fwHost): ?>
  <!-- Nessun firewall configurato -->
  <div class="no-conn">
    <div style="font-size:48px;margin-bottom:16px">🔌</div>
    <div class="no-conn-title">Nessun firewall connesso</div>
    <p class="no-conn-sub">
      <?= $isAdmin
        ? 'Configura la connessione a NethSecurity 8 dalla sezione Impostazioni.'
        : 'Contatta un amministratore per configurare la connessione al firewall.' ?>
    </p>
    <?php if ($isAdmin): ?>
      <a href="settings.php" class="btn btn-primary">⚙️ Vai alle Impostazioni</a>
    <?php endif ?>
  </div>

<?php elseif (!$fwToken): ?>
  <!-- Token mancante: solo l'admin può riconnettersi -->
  <div class="no-conn">
    <div style="font-size:48px;margin-bottom:16px">🔌</div>
    <div class="no-conn-title">Firewall non connesso</div>
    <p class="no-conn-sub">
      <?php if ($isAdmin): ?>
        Il token di connessione è scaduto o non è stato ancora configurato.<br>
        Vai nelle Impostazioni per reinserire la password e riconnetterti.
      <?php else: ?>
        Il portale non è attualmente connesso al firewall.<br>
        Contatta un amministratore per ripristinare la connessione.
      <?php endif ?>
    </p>
    <?php if ($isAdmin): ?>
      <a href="settings.php" class="btn btn-primary">⚙️ Impostazioni — Riconnetti</a>
    <?php endif ?>
  </div>

<?php else: ?>
  <!-- Tabella regole -->
  <div class="toolbar">
    <input type="text" id="search" placeholder="🔍  Cerca per nome, ID, src, dest, azione…" oninput="filterTable()" style="width:300px">
    <select id="filterType" onchange="filterTable()">
      <option value="">Tutti i tipi</option>
      <option value="forward">Forward</option>
      <option value="input">Input</option>
      <option value="output">Output</option>
    </select>
    <select id="filterAction" onchange="filterTable()">
      <option value="">Tutte le azioni</option>
      <?php
        $actions = array_unique(array_map(function($r) { return strtoupper(isset($r['target']) ? $r['target'] : ''); }, $rules));
        sort($actions);
        foreach ($actions as $a) echo "<option>" . htmlspecialchars($a) . "</option>";
      ?>
    </select>
    <div style="flex:1"></div>
    <?php if ($isAdmin && $unregisteredDropLabs > 0): ?>
      <form method="POST" action="actions/lab_pc.php" style="display:inline"
            onsubmit="return confirm('Registrare <?= (int)$unregisteredDropLabs ?> laboratori (prefisso <?= htmlspecialchars(LAB_NAME_PREFIX) ?>)?')">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
        <input type="hidden" name="op" value="register">
        <button type="submit" class="btn btn-ghost">📋 Registra laboratori (<?= (int)$unregisteredDropLabs ?>)</button>
      </form>
    <?php endif ?>
    <a href="actions/fw_refresh.php" class="btn btn-ghost">🔄 Ricarica</a>
  </div>

  <?php if ($fwError): ?>
    <div class="alert alert-err">❌ <?= htmlspecialchars($fwError) ?></div>
  <?php endif ?>

  <div class="table-wrap">
  <table id="rulesTable">
    <thead>
      <tr>
        <th>ID</th><th>Nome</th><th>Tipo</th><th>Proto</th>
        <th>Src</th><th>Dest</th><th>Porta</th><th>Azione</th><th>Stato</th><th></th>
      </tr>
    </thead>
    <tbody>
    <?php if (empty($rules)): ?>
      <tr><td colspan="10" style="text-align:center;color:#374151;padding:40px">Nessuna regola trovata</td></tr>
    <?php else: ?>
      <?php foreach ($rules as $r):
        $id      = $r['id'] ?? '';
        $name    = $r['name'] ?? $id;
        $type    = $r['_type'] ?? '';
        $proto   = is_array($r['proto'] ?? null) ? implode(',', $r['proto']) : ($r['proto'] ?? 'any');
        $src     = $r['src'] ?? '*';
        $dest    = $r['dest'] ?? '*';
        $dportRaw = $r['dest_port'] ?? null;
        if (is_array($dportRaw)) {
            $dport = implode(',', $dportRaw);
        } elseif ($dportRaw !== null && $dportRaw !== '') {
            $dport = (string)$dportRaw;
        } else {
            $dport = is_array($r['ns_service'] ?? null) ? implode(',', $r['ns_service']) : ($r['ns_service'] ?? '—');
        }
        $target  = strtoupper($r['target'] ?? '?');
        $isSys   = !empty($r['system_rule']);
        $en      = (bool)($r['enabled'] ?? true);
        $isLab   = in_array($id, $labIds, true);
        $canToggle = !$isLab && canDo($myPerms, $isAdmin, $id, 'toggle');
        $canDelete = !$isLab && canDo($myPerms, $isAdmin, $id, 'delete') && !$isSys;
        $typeColors = ['forward'=>'#a855f7','input'=>'#f97316','output'=>'#6b7280'];
        $actColors  = ['ACCEPT'=>'#22c55e','DROP'=>'#ef4444','REJECT'=>'#f97316','DNAT'=>'#a855f7','LOG'=>'#eab308'];
        $typeColor  = $typeColors[$type] ?? '#6b7280';
        $actColor   = $actColors[$target] ?? '#6b7280';
      ?>
      <tr class="rule-row <?= $en ? '' : 'disabled-row' ?>" data-name="<?= htmlspecialchars(strtolower($name)) ?>" data-id="<?= htmlspecialchars(strtolower($id)) ?>" data-type="<?= htmlspecialchars($type) ?>" data-action="<?= htmlspecialchars($target) ?>" data-src="<?= htmlspecialchars(strtolower($src)) ?>" data-dest="<?= htmlspecialchars(strtolower($dest)) ?>">
        <td style="font-size:10px;color:#374151;word-break:break-all"><?= htmlspecialchars($id) ?></td>
        <td>
          <div style="font-weight:600;color:<?= $isSys ? '#f97316' : '#e5e7eb' ?>">
            <?php if ($isLab): ?>
              <a href="lab.php?rule=<?= urlencode($id) ?>" style="color:inherit"><?= htmlspecialchars($name) ?></a>
              <span class="badge" style="background:#3b82f622;color:#3b82f6;border:1px solid #3b82f644;margin-left:4px">LAB</span>
            <?php else: ?>
              <?= htmlspecialchars($name) ?>
            <?php endif ?>
            <?php if ($isSys): ?><span class="badge" style="background:#f9731622;color:#f97316;margin-left:4px">SYS</span><?php endif ?>
          </div>
          <?php if (!empty($r['log'])): ?><div style="font-size:9px;color:#4b5563;margin-top:2px">📝 logging</div><?php endif ?>
        </td>
        <td><span class="badge" style="background:<?= $typeColor ?>22;color:<?= $typeColor ?>;border:1px solid <?= $typeColor ?>44"><?= htmlspecialchars($type) ?></span></td>
        <td style="font-size:11px;color:#6b7280"><?= htmlspecialchars($proto) ?></td>
        <td style="font-size:11px;color:#9ca3af"><?= htmlspecialchars($src) ?></td>
        <td style="font-size:11px;color:#9ca3af"><?= htmlspecialchars($dest) ?></td>
        <td style="font-size:11px;color:#6b7280"><?= htmlspecialchars($dport ?: '—') ?></td>
        <td><span class="badge" style="background:<?= $actColor ?>22;color:<?= $actColor ?>;border:1px solid <?= $actColor ?>44"><?= htmlspecialchars($target) ?></span></td>
        <td>
          <?php if ($isLab): ?>
            <a href="lab.php?rule=<?= urlencode($id) ?>" class="btn btn-ghost btn-sm" title="Apri laboratorio">💻</a>
          <?php elseif ($canToggle): ?>
            <form method="POST" action="actions/rule_toggle.php" style="display:inline">
              <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
              <input type="hidden" name="rule_id" value="<?= htmlspecialchars($id) ?>">
              <input type="hidden" name="enabled" value="<?= $en ? '0' : '1' ?>">
              <button type="submit" class="toggle <?= $en ? 'toggle-on' : 'toggle-off' ?>" title="<?= $en ? 'Disabilita' : 'Abilita' ?>"></button>
            </form>
          <?php else: ?>
            <span class="toggle <?= $en ? 'toggle-on' : 'toggle-off' ?>" style="opacity:.4;cursor:not-allowed"></span>
          <?php endif ?>
        </td>
        <td>
          <?php if ($canDelete): ?>
            <form method="POST" action="actions/rule_delete.php" style="display:inline" onsubmit="return confirm('Eliminare la regola «<?= htmlspecialchars(addslashes($name)) ?>»?')">
              <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
              <input type="hidden" name="rule_id" value="<?= htmlspecialchars($id) ?>">
              <button type="submit" class="btn-icon" title="Elimina">🗑</button>
            </form>
          <?php endif ?>
        </td>
      </tr>
      <?php endforeach ?>
    <?php endif ?>
    </tbody>
  </table>
  </div>
  <div style="margin-top:8px;font-size:11px;color:#374151"><?= count($rules) ?> regole · live da <?= htmlspecialchars($fwHost) ?></div>
<?php endif ?>

</div><!-- .container -->

<script>
function filterTable() {
  const q    = document.getElementById('search').value.toLowerCase();
  const type = document.getElementById('filterType').value.toLowerCase();
  const act  = document.getElementById('filterAction').value.toUpperCase();
  document.querySelectorAll('#rulesTable tbody tr.rule-row').forEach(tr => {
    const match =
      (!q    || tr.dataset.name.includes(q) || tr.dataset.id.includes(q) || tr.dataset.src.includes(q) || tr.dataset.dest.includes(q)) &&
      (!type || tr.dataset.type === type) &&
      (!act  || tr.dataset.action === act);
    tr.style.display = match ? '' : 'none';
  });
}
</script>
</body>
</html>
