<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../settings.php'); exit;
}

$title   = trim($_POST['portal_title'] ?? '');
$autoRef = isset($_POST['auto_refresh']) ? '1' : '0';
$interval = max(10, min(3600, (int)($_POST['refresh_interval'] ?? 60)));

if ($title) setSetting('portal_title', $title);
setSetting('auto_refresh',     $autoRef);
setSetting('refresh_interval', (string)$interval);

auditLog('settings_save', 'portal', 'Impostazioni portale aggiornate');
flash('ok', 'Impostazioni salvate');
header('Location: ../settings.php');
exit;
