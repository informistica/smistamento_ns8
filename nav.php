<?php
// nav.php — Barra di navigazione condivisa
// Richiede che $user sia già definito dalla pagina che include questo file
$currentPage = basename($_SERVER['PHP_SELF']);
$fwConnected = (getFwToken() !== null);
?>
<nav class="nav">
  <div class="nav-brand">
    <div class="nav-logo">🔥</div>
    <div>
      <div class="nav-title"><?= portalTitle() ?></div>
      <div class="nav-sub"><?= $fwConnected ? htmlspecialchars(getSetting('fw_host')) : 'firewall non connesso' ?></div>
    </div>
  </div>

  <a href="index.php"    class="nav-link <?= $currentPage==='index.php'    ? 'active':'' ?>">🛡️ Regole</a>
  <?php if (isAdmin($user)): ?>
  <a href="users.php"    class="nav-link <?= $currentPage==='users.php'    ? 'active':'' ?>">👤 Utenti & Permessi</a>
  <?php endif ?>
  <a href="settings.php" class="nav-link <?= $currentPage==='settings.php' ? 'active':'' ?>">⚙️ Impostazioni</a>
  <?php if (isAdmin($user)): ?>
  <a href="audit.php"    class="nav-link <?= $currentPage==='audit.php'    ? 'active':'' ?>">📋 Audit Log</a>
  <?php endif ?>

  <div class="nav-right">
    <span class="dot <?= $fwConnected ? 'dot-ok' : 'dot-err' ?>"></span>
    <div class="nav-user">
      <span><?= htmlspecialchars($user['username']) ?></span>
      <span class="badge role-<?= $user['role'] ?>"><?= ['superadmin'=>'Super Admin','operator'=>'Operatore','viewer'=>'Viewer'][$user['role']] ?></span>
    </div>
    <a href="actions/logout.php" class="btn btn-ghost btn-sm">Esci</a>
  </div>
</nav>
