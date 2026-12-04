<?php
require_once __DIR__ . '/config.php';
$user = requireAdmin();

$users = db()->query(
    "SELECT id, username, full_name, email, role, avatar FROM users ORDER BY created_at"
)->fetchAll();

// Carica permessi di tutti gli utenti non-admin
$permsAll = [];
foreach ($users as $u) {
    if ($u['role'] === 'superadmin') continue;
    $st = db()->prepare("SELECT rule_id, can_view, can_edit, can_toggle, can_delete FROM permissions WHERE user_id=?");
    $st->execute([$u['id']]);
    foreach ($st->fetchAll() as $p) {
        $arr = [];
        if ($p['can_view'])   $arr[] = 'view';
        if ($p['can_edit'])   $arr[] = 'edit';
        if ($p['can_toggle']) $arr[] = 'toggle';
        if ($p['can_delete']) $arr[] = 'delete';
        $permsAll[$u['id']][$p['rule_id']] = $arr;
    }
}

// Regole disponibili (per il modal permessi)
$fwHost  = getSetting('fw_host');
$fwToken = getFwToken();
if ($fwHost && !$fwToken) $fwToken = tryRenewFwToken();
try {
    $rules = ($fwHost && $fwToken) ? nethListRules($fwHost, $fwToken) : [];
} catch (Exception $e) {
    $rules = [];
}

$msgOk  = flash('ok');
$msgErr = flash('err');

$roleLabels = ['superadmin'=>'Super Admin','operator'=>'Operatore','viewer'=>'Viewer'];
$roleClass  = ['superadmin'=>'role-superadmin','operator'=>'role-operator','viewer'=>'role-viewer'];
?>
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= portalTitle() ?> — Utenti</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style><?php include __DIR__ . '/style.php'; ?>
.modal-overlay{display:none;position:fixed;inset:0;background:#000a;z-index:100;align-items:center;justify-content:center;backdrop-filter:blur(4px)}
.modal-overlay.open{display:flex}
.modal{background:#111827;border:1px solid #1f2937;border-radius:8px;box-shadow:0 25px 60px #000c;width:860px;max-width:95vw;max-height:90vh;display:flex;flex-direction:column}
.modal-head{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid #1f2937;background:#0d1117}
.modal-head strong{font-size:14px;color:#f9fafb}
.modal-close{background:none;border:none;color:#6b7280;cursor:pointer;font-size:18px;line-height:1}
.modal-body{padding:20px;overflow-y:auto;flex:1}
.perm-table-head{display:grid;grid-template-columns:1fr 80px 80px 90px 70px 48px;padding:8px 12px;background:#0d1117;border-bottom:1px solid #1f2937}
.perm-row{display:grid;grid-template-columns:1fr 80px 80px 90px 70px 48px;align-items:center;padding:9px 12px;border-bottom:1px solid #1a2234}
.perm-row:last-child{border-bottom:none}
.perm-row.has-perms{background:#0f1a2b}
</style>
</head>
<body>
<?php include __DIR__ . '/nav.php'; ?>
<div class="container">

<?php if ($msgOk): ?><div class="alert alert-ok">✅ <?= htmlspecialchars($msgOk) ?></div><?php endif ?>
<?php if ($msgErr): ?><div class="alert alert-err">❌ <?= htmlspecialchars($msgErr) ?></div><?php endif ?>

<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">
  <h2 style="font-size:18px;font-weight:800;color:#f9fafb">Utenti & Permessi Portale</h2>
  <button class="btn btn-primary" onclick="openUserModal()">+ Nuovo Utente</button>
</div>

<div class="alert" style="background:#0a0e1a;border-color:#1f2937;color:#4b5563;font-size:11px;margin-bottom:20px">
  ℹ️ Gli utenti del portale sono separati dagli utenti di NethSecurity. Le credenziali e i permessi sono gestiti qui.
</div>

<!-- Lista utenti -->
<?php foreach ($users as $u):
  $uid  = $u['id'];
  $role = $u['role'];
  $vis  = $role==='superadmin' ? count($rules) : count(array_filter($rules, function($r) use ($permsAll, $uid) { $rid = isset($r['id']) ? $r['id'] : ''; return !empty($permsAll[$uid][$rid]) && in_array('view', $permsAll[$uid][$rid]); }));
  $edit = $role==='superadmin' ? count($rules) : count(array_filter($rules, function($r) use ($permsAll, $uid) { $rid = isset($r['id']) ? $r['id'] : ''; return !empty($permsAll[$uid][$rid]) && in_array('edit', $permsAll[$uid][$rid]); }));
  $avatarColors = ['superadmin'=>'#f97316','operator'=>'#3b82f6','viewer'=>'#6b7280'];
  $ac = $avatarColors[$role] ?? '#6b7280';
?>
<div class="user-row">
  <div class="avatar" style="width:44px;height:44px;font-size:15px;background:<?= $ac ?>22;border:1.5px solid <?= $ac ?>66;color:<?= $ac ?>">
    <?= htmlspecialchars($u['avatar']) ?>
  </div>
  <div style="flex:1">
    <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
      <span style="font-weight:700;color:#f9fafb;font-size:15px"><?= htmlspecialchars($u['full_name'] ?: $u['username']) ?></span>
      <span class="badge <?= $roleClass[$role] ?>"><?= $roleLabels[$role] ?></span>
    </div>
    <div style="font-size:12px;color:#4b5563">@<?= htmlspecialchars($u['username']) ?><?= $u['email'] ? ' · '.htmlspecialchars($u['email']) : '' ?></div>
  </div>
  <div style="display:flex;gap:20px;align-items:center">
    <div style="text-align:center">
      <div style="font-size:20px;font-weight:800;color:#3b82f6"><?= $role==='superadmin' ? 'ALL' : $vis ?></div>
      <div style="font-size:9px;color:#4b5563;text-transform:uppercase;letter-spacing:.08em">Visibili</div>
    </div>
    <div style="text-align:center">
      <div style="font-size:20px;font-weight:800;color:#22c55e"><?= $role==='superadmin' ? 'ALL' : $edit ?></div>
      <div style="font-size:9px;color:#4b5563;text-transform:uppercase;letter-spacing:.08em">Modificabili</div>
    </div>
  </div>
  <div style="display:flex;gap:8px">
    <button class="btn btn-ghost btn-sm" onclick="openPermModal(<?= htmlspecialchars(json_encode($u)) ?>, <?= htmlspecialchars(json_encode($permsAll[$uid] ?? (object)[])) ?>)">
      🔑 Permessi
    </button>
    <button class="btn btn-ghost btn-sm" onclick="openUserModal(<?= htmlspecialchars(json_encode($u)) ?>)">✏️</button>
    <?php if ($role !== 'superadmin'): ?>
    <form method="POST" action="actions/user_delete.php" style="display:inline"
          onsubmit="return confirm('Eliminare l\'utente <?= htmlspecialchars(addslashes($u['username'])) ?>?')">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : ($_SESSION['csrf'] = bin2hex(random_bytes(16)))) ?>">
      <input type="hidden" name="user_id" value="<?= htmlspecialchars($uid) ?>">
      <button type="submit" class="btn btn-ghost btn-sm" style="color:#ef4444;border-color:#ef444433">🗑</button>
    </form>
    <?php endif ?>
  </div>
</div>
<?php endforeach ?>

<!-- Matrice permessi -->
<?php if (!empty($rules)): ?>
<h3 style="font-size:11px;color:#4b5563;text-transform:uppercase;letter-spacing:.08em;margin:24px 0 12px">Matrice Permessi</h3>
<div class="table-wrap">
<table>
  <thead>
    <tr>
      <th style="position:sticky;left:0;background:#060c14;min-width:220px">Regola</th>
      <?php foreach (array_filter($users, function($u){ return $u['role']!=='superadmin'; }) as $u): ?>
        <th style="text-align:center;min-width:80px">
          <div style="display:flex;flex-direction:column;align-items:center;gap:3px">
            <div class="avatar" style="width:22px;height:22px;font-size:8px;background:<?= $avatarColors[$u['role']] ?? '#6b7280' ?>22;border:1.5px solid <?= $avatarColors[$u['role']] ?? '#6b7280' ?>66;color:<?= $avatarColors[$u['role']] ?? '#6b7280' ?>"><?= htmlspecialchars($u['avatar']) ?></div>
            <span style="font-size:9px"><?= htmlspecialchars($u['username']) ?></span>
          </div>
        </th>
      <?php endforeach ?>
    </tr>
  </thead>
  <tbody>
    <?php foreach (array_slice($rules, 0, 50) as $i => $r):
      $rid = $r['id'] ?? '';
    ?>
    <tr style="background:<?= $i%2===0?'#0d1117':'#0a0e17' ?>">
      <td style="position:sticky;left:0;background:<?= $i%2===0?'#0d1117':'#0a0e17' ?>">
        <div style="font-size:11px;font-weight:600;color:<?= !empty($r['system_rule'])?'#f97316':'#e5e7eb' ?>"><?= htmlspecialchars($r['name'] ?? $rid) ?></div>
        <div style="font-size:9px;color:#374151"><?= htmlspecialchars($rid) ?> · <?= htmlspecialchars($r['_type'] ?? '') ?></div>
      </td>
      <?php foreach (array_filter($users, function($u){ return $u['role']!=='superadmin'; }) as $u):
        $rp = $permsAll[$u['id']][$rid] ?? [];
        $pColors = ['view'=>'#3b82f6','edit'=>'#22c55e','toggle'=>'#f97316','delete'=>'#ef4444'];
        $pLabels = ['view'=>'view','edit'=>'edit','toggle'=>'tog','delete'=>'del'];
      ?>
      <td style="text-align:center">
        <?php if (empty($rp)): ?>
          <span style="color:#1f2937;font-size:12px">—</span>
        <?php else: ?>
          <div style="display:flex;flex-wrap:wrap;gap:2px;justify-content:center">
            <?php foreach ($rp as $p): ?>
              <span style="font-size:8px;padding:1px 4px;border-radius:2px;background:<?= $pColors[$p] ?>22;color:<?= $pColors[$p] ?>;font-weight:700"><?= $pLabels[$p] ?></span>
            <?php endforeach ?>
          </div>
        <?php endif ?>
      </td>
      <?php endforeach ?>
    </tr>
    <?php endforeach ?>
    <?php if (count($rules) > 50): ?>
      <tr><td colspan="<?= count(array_filter($users, function($u){ return $u['role']!=='superadmin'; }))+1 ?>" style="padding:8px 14px;color:#374151;font-size:11px">+ <?= count($rules)-50 ?> altre regole</td></tr>
    <?php endif ?>
  </tbody>
</table>
</div>
<?php endif ?>

</div><!-- container -->

<!-- Modal Utente -->
<div class="modal-overlay" id="userModal" onclick="if(event.target===this)closeUserModal()">
  <div class="modal" style="width:460px">
    <div class="modal-head">
      <strong id="userModalTitle">Nuovo Utente</strong>
      <button class="modal-close" onclick="closeUserModal()">✕</button>
    </div>
    <div class="modal-body">
      <form method="POST" action="actions/user_save.php">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : ($_SESSION['csrf'] = bin2hex(random_bytes(16)))) ?>">
        <input type="hidden" name="user_id" id="editUserId">
        <div style="display:flex;flex-direction:column;gap:14px">
          <label class="field-label">Username<input type="text" name="username" id="editUsername" required></label>
          <label class="field-label">Nome completo<input type="text" name="full_name" id="editFullName"></label>
          <label class="field-label">Email<input type="email" name="email" id="editEmail"></label>
          <label class="field-label">
            Password
            <span class="field-hint" id="pwHint">(min. 4 caratteri)</span>
            <input type="password" name="password" id="editPassword" placeholder="••••••••">
          </label>
          <label class="field-label">Ruolo
            <select name="role" id="editRole">
              <option value="viewer">Viewer — solo lettura</option>
              <option value="operator">Operatore</option>
              <option value="superadmin">Super Admin — accesso totale</option>
            </select>
          </label>
          <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:8px">
            <button type="button" class="btn btn-ghost" onclick="closeUserModal()">Annulla</button>
            <button type="submit" class="btn btn-primary">Salva</button>
          </div>
        </div>
      </form>
    </div>
  </div>
</div>

<!-- Modal Permessi -->
<div class="modal-overlay" id="permModal" onclick="if(event.target===this)closePermModal()">
  <div class="modal">
    <div class="modal-head">
      <strong id="permModalTitle">Permessi</strong>
      <button class="modal-close" onclick="closePermModal()">✕</button>
    </div>
    <div class="modal-body">
      <form method="POST" action="actions/perms_save.php" id="permForm">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="user_id" id="permUserId">
        <div style="display:flex;gap:8px;margin-bottom:12px">
          <input type="text" id="permSearch" placeholder="🔍 Filtra regole…" oninput="filterPerms()" style="flex:1">
          <button type="button" class="btn btn-ghost btn-sm" style="color:#22c55e;border-color:#22c55e44" onclick="grantAll()">✅ Tutto</button>
          <button type="button" class="btn btn-ghost btn-sm" style="color:#ef4444;border-color:#ef444433" onclick="revokeAll()">🚫 Niente</button>
        </div>

        <!-- Header colonne -->
        <div class="perm-table-head" style="font-size:10px;font-weight:700;color:#4b5563;text-transform:uppercase;letter-spacing:.08em">
          <span>Regola</span>
          <span style="text-align:center">Visualiz.</span>
          <span style="text-align:center">Modifica</span>
          <span style="text-align:center">Abilita</span>
          <span style="text-align:center">Elimina</span>
          <span style="text-align:center">Tutti</span>
        </div>
        <div id="permRows" style="max-height:420px;overflow-y:auto;border:1px solid #1f2937;border-top:none;border-radius:0 0 6px 6px">
          <?php foreach ($rules as $r):
            $rid = htmlspecialchars($r['id'] ?? '');
            $rname = htmlspecialchars($r['name'] ?? $r['id'] ?? '—');
            $rtype = htmlspecialchars($r['_type'] ?? '');
          ?>
          <div class="perm-row" data-rule-name="<?= strtolower($r['name'] ?? $r['id'] ?? '') ?>">
            <div>
              <div style="font-size:12px;font-weight:600;color:<?= !empty($r['system_rule'])?'#f97316':'#e5e7eb' ?>"><?= $rname ?></div>
              <div style="font-size:10px;color:#4b5563"><?= $rid ?> · <?= $rtype ?></div>
            </div>
            <?php foreach (['view','edit','toggle','delete'] as $p): ?>
              <div style="display:flex;justify-content:center">
                <input type="checkbox" name="perms[<?= $rid ?>][]" value="<?= $p ?>" class="perm-cb perm-cb-<?= $p ?>"
                  style="width:16px;height:16px;cursor:pointer;accent-color:#3b82f6">
              </div>
            <?php endforeach ?>
            <div style="display:flex;justify-content:center">
              <input type="checkbox" class="perm-all-cb" style="width:16px;height:16px;cursor:pointer;accent-color:#f97316"
                onchange="toggleAllPerms(this)">
            </div>
          </div>
          <?php endforeach ?>
          <?php if (empty($rules)): ?>
            <div style="padding:24px;text-align:center;color:#374151;font-size:12px">
              Nessuna regola caricata — connetti il firewall dalla pagina principale
            </div>
          <?php endif ?>
        </div>

        <div style="display:flex;justify-content:flex-end;margin-top:16px;gap:10px">
          <button type="button" class="btn btn-ghost" onclick="closePermModal()">Annulla</button>
          <button type="submit" class="btn btn-primary">Salva Permessi</button>
        </div>
      </form>
    </div>
  </div>
</div>

<script>
const ALL_PERMS = ['view','edit','toggle','delete'];

// ── Modal Utente ──────────────────────────────────────────────
function openUserModal(u) {
  document.getElementById('userModal').classList.add('open');
  if (u) {
    document.getElementById('userModalTitle').textContent = 'Modifica Utente';
    document.getElementById('editUserId').value   = u.id;
    document.getElementById('editUsername').value = u.username;
    document.getElementById('editFullName').value = u.full_name || '';
    document.getElementById('editEmail').value    = u.email || '';
    document.getElementById('editRole').value     = u.role;
    document.getElementById('pwHint').textContent = '(lascia vuoto per non cambiare)';
    document.getElementById('editPassword').required = false;
  } else {
    document.getElementById('userModalTitle').textContent = 'Nuovo Utente';
    document.getElementById('editUserId').value   = '';
    document.getElementById('editUsername').value = '';
    document.getElementById('editFullName').value = '';
    document.getElementById('editEmail').value    = '';
    document.getElementById('editRole').value     = 'viewer';
    document.getElementById('pwHint').textContent = '(min. 4 caratteri)';
    document.getElementById('editPassword').required = true;
  }
}
function closeUserModal() { document.getElementById('userModal').classList.remove('open'); }

// ── Modal Permessi ────────────────────────────────────────────
function openPermModal(u, currentPerms) {
  document.getElementById('permModal').classList.add('open');
  document.getElementById('permModalTitle').textContent = `Permessi — ${u.full_name || u.username} (@${u.username})`;
  document.getElementById('permUserId').value = u.id;
  document.getElementById('permSearch').value = '';

  // Imposta checkbox dai permessi esistenti
  document.querySelectorAll('.perm-row').forEach(row => {
    row.style.display = '';
    const ruleId = row.querySelector('input[type=checkbox]')?.name?.match(/\[([^\]]+)\]/)?.[1];
    if (!ruleId) return;
    const perms = (currentPerms && currentPerms[ruleId]) ? currentPerms[ruleId] : [];
    ALL_PERMS.forEach(p => {
      const cb = row.querySelector(`.perm-cb-${p}`);
      if (cb) cb.checked = perms.includes(p);
    });
    const allCb = row.querySelector('.perm-all-cb');
    if (allCb) allCb.checked = ALL_PERMS.every(p => perms.includes(p));
    row.style.background = perms.length > 0 ? '#0f1a2b' : '';
  });
}
function closePermModal() { document.getElementById('permModal').classList.remove('open'); }

function toggleAllPerms(allCb) {
  const row = allCb.closest('.perm-row');
  ALL_PERMS.forEach(p => { const cb = row.querySelector(`.perm-cb-${p}`); if (cb) cb.checked = allCb.checked; });
  row.style.background = allCb.checked ? '#0f1a2b' : '';
}

function grantAll() {
  document.querySelectorAll('.perm-row').forEach(row => {
    ALL_PERMS.forEach(p => { const cb = row.querySelector(`.perm-cb-${p}`); if (cb) cb.checked = true; });
    const allCb = row.querySelector('.perm-all-cb'); if (allCb) allCb.checked = true;
    row.style.background = '#0f1a2b';
  });
}
function revokeAll() {
  document.querySelectorAll('.perm-row input[type=checkbox]').forEach(cb => cb.checked = false);
  document.querySelectorAll('.perm-row').forEach(row => row.style.background = '');
}

function filterPerms() {
  const q = document.getElementById('permSearch').value.toLowerCase();
  document.querySelectorAll('.perm-row').forEach(row => {
    row.style.display = !q || row.dataset.ruleName.includes(q) ? '' : 'none';
  });
}

// Sync "tutti" checkbox quando si clicca singola perm
document.querySelectorAll('.perm-row').forEach(row => {
  ALL_PERMS.forEach(p => {
    const cb = row.querySelector(`.perm-cb-${p}`);
    if (cb) cb.addEventListener('change', () => {
      const allCb = row.querySelector('.perm-all-cb');
      if (allCb) allCb.checked = ALL_PERMS.every(p2 => row.querySelector(`.perm-cb-${p2}`)?.checked);
      row.style.background = ALL_PERMS.some(p2 => row.querySelector(`.perm-cb-${p2}`)?.checked) ? '#0f1a2b' : '';
    });
  });
});
</script>
</body>
</html>
