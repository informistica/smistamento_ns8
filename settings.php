<?php
require_once __DIR__ . '/config.php';
$user    = requireLogin();
$isAdmin = isAdmin($user);
$msgOk   = flash('ok');
$msgErr  = flash('err');
$csrf    = isset($_SESSION['csrf']) ? $_SESSION['csrf'] : ($_SESSION['csrf'] = bin2hex(random_bytes(16)));

$fwHost     = getSetting('fw_host');
$fwApiUser  = getSetting('fw_api_username', 'root');
$fwToken    = getFwToken();
if ($fwHost && !$fwToken) $fwToken = tryRenewFwToken();
$portalTitle      = getSetting('portal_title', 'NethSecurity 8 Portal');
$autoRefresh      = getSetting('auto_refresh', '0');
$refreshInt       = getSetting('refresh_interval', '60');
$allowedNetworks  = getSetting('allowed_networks', '');
$checkXff         = getSetting('check_xff', '0');
$trustedProxies   = getSetting('trusted_proxies', '');
?>
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= htmlspecialchars($portalTitle) ?> — Impostazioni</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style><?php include __DIR__ . '/style.php'; ?></style>
</head>
<body>
<?php include __DIR__ . '/nav.php'; ?>
<div class="container">

<?php if ($msgOk): ?><div class="alert alert-ok">✅ <?= htmlspecialchars($msgOk) ?></div><?php endif ?>
<?php if ($msgErr): ?><div class="alert alert-err">❌ <?= htmlspecialchars($msgErr) ?></div><?php endif ?>

<!-- ── Connessione Firewall ── -->
<div class="card">
  <div class="card-header">
    <strong>🔌 Connessione Firewall NethSecurity 8</strong>
    <?php if ($isAdmin): ?>
      <span style="font-size:10px;color:#f97316;background:#f9731622;border:1px solid #f9731633;border-radius:3px;padding:2px 8px;font-weight:700">🔒 SOLO ADMIN</span>
    <?php endif ?>
  </div>
  <div class="card-body">
    <?php if (!$isAdmin): ?>
      <div class="alert alert-warn">
        🔒 <strong>Accesso riservato agli amministratori.</strong>
        I parametri di connessione al firewall sono modificabili solo dai Super Admin.
      </div>
      <div class="grid-2" style="margin-top:12px">
        <label class="field-label">Host / IP Firewall<input type="text" value="<?= htmlspecialchars($fwHost) ?>" readonly></label>
        <label class="field-label">Utente API<input type="text" value="<?= htmlspecialchars($fwApiUser) ?>" readonly></label>
      </div>
    <?php else: ?>
      <!-- Stato connessione -->
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:16px;padding:10px 14px;background:#060c14;border-radius:6px;border:1px solid #1f2937">
        <span class="dot <?= $fwToken ? 'dot-ok' : 'dot-err' ?>"></span>
        <span style="font-size:12px;color:#6b7280">
          <?= $fwToken
            ? 'Connesso a <strong style="color:#9ca3af">'.htmlspecialchars($fwHost).'</strong> come <strong style="color:#9ca3af">'.htmlspecialchars($fwApiUser).'</strong>'
            : '<span style="color:#ef4444">Nessun firewall connesso</span>' ?>
        </span>
      </div>

      <form method="POST" action="actions/fw_connect.php">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : ($_SESSION['csrf'] = bin2hex(random_bytes(16)))) ?>">
        <input type="hidden" name="redirect" value="settings.php">
        <div class="grid-3" style="margin-bottom:14px">
          <label class="field-label" style="grid-column:1/3">Host / IP Firewall
            <input type="text" name="fw_host" value="<?= htmlspecialchars($fwHost) ?>" placeholder="https://192.168.1.1">
          </label>
          <label class="field-label">Username API
            <input type="text" name="api_username" value="<?= htmlspecialchars($fwApiUser) ?>" placeholder="root">
          </label>
        </div>
        <div class="grid-3" style="margin-bottom:14px">
          <label class="field-label" style="grid-column:1/2">Password API
            <span class="field-hint">viene salvata cifrata per il rinnovo automatico del token</span>
            <input type="password" name="api_password" placeholder="••••••••">
          </label>
        </div>
        <div style="background:#0a0e1a;border:1px solid #1f2937;border-radius:6px;padding:10px 14px;font-size:11px;color:#4b5563;margin-bottom:14px;line-height:1.7">
          ℹ️ Con certificati self-signed, apri prima
          <a href="<?= htmlspecialchars($fwHost) ?>" target="_blank"><?= htmlspecialchars($fwHost) ?></a>
          nel browser e accetta il certificato, poi riprova. La connessione avviene lato server (PHP + cURL), quindi il problema CORS non si applica.
        </div>
        <div style="display:flex;gap:10px">
          <button type="submit" class="btn btn-primary">✅ Applica & Connetti</button>
        </div>
      </form>
      <?php if ($fwToken): ?>
      <form method="POST" action="actions/fw_disconnect.php" style="margin-top:10px">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
        <button type="submit" class="btn btn-ghost" style="color:#ef4444;border-color:#ef444433">Disconnetti</button>
      </form>
      <?php endif ?>
    <?php endif ?>
  </div>
</div>

<!-- ── Impostazioni Portale ── -->
<div class="card">
  <div class="card-header">
    <strong>⚙️ Impostazioni Portale</strong>
    <?php if ($isAdmin): ?>
      <span style="font-size:10px;color:#f97316;background:#f9731622;border:1px solid #f9731633;border-radius:3px;padding:2px 8px;font-weight:700">🔒 SOLO ADMIN</span>
    <?php endif ?>
  </div>
  <div class="card-body">
    <?php if (!$isAdmin): ?>
      <div class="alert alert-warn" style="margin-bottom:12px">
        🔒 Modificabile solo dagli amministratori.
      </div>
      <div class="grid-3">
        <label class="field-label">Nome Portale<input type="text" value="<?= htmlspecialchars($portalTitle) ?>" readonly></label>
        <label class="field-label">Auto-refresh<input type="text" value="<?= $autoRefresh ? 'Abilitato' : 'Disabilitato' ?>" readonly></label>
        <label class="field-label">Intervallo (sec)<input type="text" value="<?= htmlspecialchars($refreshInt) ?>" readonly></label>
      </div>
    <?php else: ?>
      <form method="POST" action="actions/settings_save.php">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <div class="grid-3" style="margin-bottom:16px">
          <label class="field-label" style="grid-column:1/2">Nome del Portale
            <input type="text" name="portal_title" value="<?= htmlspecialchars($portalTitle) ?>" placeholder="NethSecurity 8 Portal">
          </label>
          <label class="field-label">Auto-refresh
            <div style="display:flex;align-items:center;gap:10px;margin-top:6px">
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:13px;font-weight:400;color:#e5e7eb;text-transform:none;letter-spacing:0">
                <input type="checkbox" name="auto_refresh" value="1" <?= $autoRefresh ? 'checked' : '' ?> id="arCheck"
                  onchange="document.getElementById('riField').disabled=!this.checked"
                  style="width:16px;height:16px;cursor:pointer;accent-color:#3b82f6">
                Abilitato
              </label>
            </div>
          </label>
          <label class="field-label">Intervallo (secondi)
            <input type="number" name="refresh_interval" id="riField" min="10" max="3600"
              value="<?= htmlspecialchars($refreshInt) ?>" <?= $autoRefresh ? '' : 'disabled' ?>>
          </label>
        </div>
        <button type="submit" class="btn btn-primary">💾 Salva Impostazioni</button>
      </form>
    <?php endif ?>
  </div>
</div>


<!-- ── Restrizione Accesso per IP ── -->
<div class="card">
  <div class="card-header">
    <strong>🌐 Restrizione Accesso per IP</strong>
    <?php if ($isAdmin): ?>
      <span style="font-size:10px;color:#f97316;background:#f9731622;border:1px solid #f9731633;border-radius:3px;padding:2px 8px;font-weight:700">🔒 SOLO ADMIN</span>
    <?php endif ?>
  </div>
  <div class="card-body">
    <?php if (!$isAdmin): ?>
      <div class="alert alert-warn">🔒 Modificabile solo dagli amministratori.</div>
      <div class="grid-2" style="margin-top:12px">
        <div><label class="field-label">Reti consentite<input type="text" value="<?= $allowedNetworks ? htmlspecialchars($allowedNetworks) : 'Nessuna restrizione' ?>" readonly></label></div>
        <div><label class="field-label">Proxy fidati<input type="text" value="<?= $trustedProxies !== '' ? htmlspecialchars($trustedProxies) : 'Nessuno' ?>" readonly></label></div>
      </div>
    <?php else: ?>
      <form method="POST" action="actions/ip_restriction_save.php">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
        <div style="display:flex;flex-direction:column;gap:14px;margin-bottom:16px">
          <label class="field-label">
            Reti consentite (CIDR separati da virgola)
            <span class="field-hint">vuoto = nessuna restrizione, tutti gli IP possono accedere</span>
            <input type="text" name="allowed_networks" value="<?= htmlspecialchars($allowedNetworks) ?>"
              placeholder="es. 192.168.1.0/24,10.8.0.0/24">
          </label>
          <label class="field-label">
            Proxy fidati (IP o CIDR separati da virgola)
            <span class="field-hint">obbligatori se usi X-Forwarded-For; un IP singolo vale come /32</span>
            <input type="text" name="trusted_proxies" value="<?= htmlspecialchars($trustedProxies) ?>"
              placeholder="es. 192.168.8.1">
          </label>
          <label class="field-label" style="flex-direction:row;align-items:center;gap:10px;text-transform:none;font-size:13px;font-weight:400;color:#e5e7eb;letter-spacing:0">
            <input type="checkbox" name="check_xff" value="1" <?= $checkXff === '1' ? 'checked' : '' ?>
              style="width:16px;height:16px;cursor:pointer;accent-color:#3b82f6">
            Considera <code style="background:#1f2937;padding:1px 5px;border-radius:3px;font-size:12px">X-Forwarded-For</code>
            (abilita se usi un reverse proxy davanti al portale)
          </label>
          <?php if ($checkXff === '1' && trim($trustedProxies) === ''): ?>
            <div class="alert alert-warn" style="margin:0">
              ⚠️ <code>X-Forwarded-For</code> è attivo ma non hai impostato alcun proxy fidato:
              l'header viene ignorato e si usa solo <code>REMOTE_ADDR</code>.
            </div>
          <?php endif ?>
        </div>
        <div style="padding:10px 14px;background:#0a0e1a;border:1px solid #1f2937;border-radius:6px;font-size:11px;color:#4b5563;margin-bottom:14px;line-height:1.7">
          ℹ️ <strong style="color:#6b7280">Attenzione:</strong> se imposti reti non corrette potresti bloccarti fuori dal portale.
          Il tuo IP attuale è: <strong style="color:#9ca3af"><?= htmlspecialchars(clientIp()) ?></strong>
        </div>
        <button type="submit" class="btn btn-primary">💾 Salva Restrizioni IP</button>
      </form>
    <?php endif ?>
  </div>
</div>

<!-- ── Cambia Password ── -->
<div class="card">
  <div class="card-header">
    <strong>🔑 Cambia Password</strong>
    <span style="font-size:12px;color:#6b7280">Account: @<?= htmlspecialchars($user['username']) ?></span>
  </div>
  <div class="card-body">
    <form method="POST" action="actions/change_password.php">
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
      <div class="grid-3" style="margin-bottom:16px">
        <label class="field-label">Password attuale<input type="password" name="current_password" required placeholder="••••••••"></label>
        <label class="field-label">Nuova password<input type="password" name="new_password" required placeholder="••••••••" minlength="4"></label>
        <label class="field-label">Conferma<input type="password" name="confirm_password" required placeholder="••••••••"></label>
      </div>
      <button type="submit" class="btn btn-primary">Cambia Password</button>
    </form>
  </div>
</div>

<!-- ── Stato Sessione ── -->
<div class="card">
  <div class="card-header"><strong>📡 Stato Sessione</strong></div>
  <div class="card-body">
    <div class="grid-3">
      <div style="background:#060c14;border:1px solid #1f2937;border-radius:6px;padding:12px 14px">
        <div style="font-size:10px;color:#4b5563;text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px">Utente portale</div>
        <div style="display:flex;align-items:center;gap:8px">
          <div class="avatar" style="width:28px;height:28px;font-size:11px;background:<?= ['superadmin'=>'#f97316','operator'=>'#3b82f6','viewer'=>'#6b7280'][$user['role']] ?>22;border:1.5px solid <?= ['superadmin'=>'#f97316','operator'=>'#3b82f6','viewer'=>'#6b7280'][$user['role']] ?>66;color:<?= ['superadmin'=>'#f97316','operator'=>'#3b82f6','viewer'=>'#6b7280'][$user['role']] ?>">
            <?= htmlspecialchars($user['avatar']) ?>
          </div>
          <div>
            <div style="font-size:13px;font-weight:700;color:#f9fafb"><?= htmlspecialchars($user['full_name'] ?: $user['username']) ?></div>
            <div style="font-size:10px;color:#4b5563">@<?= htmlspecialchars($user['username']) ?></div>
          </div>
        </div>
      </div>
      <div style="background:#060c14;border:1px solid #1f2937;border-radius:6px;padding:12px 14px">
        <div style="font-size:10px;color:#4b5563;text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px">Firewall</div>
        <div style="display:flex;align-items:center;gap:6px">
          <span class="dot <?= $fwToken ? 'dot-ok' : 'dot-err' ?>"></span>
          <span style="font-size:12px;color:<?= $fwToken?'#9ca3af':'#6b7280' ?>"><?= $fwHost ? htmlspecialchars($fwHost) : 'Non configurato' ?></span>
        </div>
      </div>
      <div style="background:#060c14;border:1px solid #1f2937;border-radius:6px;padding:12px 14px">
        <div style="font-size:10px;color:#4b5563;text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px">Ruolo</div>
        <span class="badge role-<?= $user['role'] ?>"><?= ['superadmin'=>'Super Admin','operator'=>'Operatore','viewer'=>'Viewer'][$user['role']] ?></span>
      </div>
    </div>
  </div>
</div>

</div><!-- container -->
</body>
</html>
