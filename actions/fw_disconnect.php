<?php
require_once __DIR__ . '/../config.php';
$user = requireAdmin();
startSession();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    flash('err', 'Metodo non consentito');
    header('Location: ../settings.php');
    exit;
}

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido');
    header('Location: ../settings.php');
    exit;
}

clearFwToken();
clearFwCredentials();
auditLog('fw_disconnect', getSetting('fw_host', ''), 'Disconnessione dal firewall', $user);
flash('ok', 'Disconnesso dal firewall');
header('Location: ../settings.php');
exit;
