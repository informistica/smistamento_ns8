<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../users.php'); exit;
}

$uid = trim($_POST['user_id'] ?? '');
if (!$uid) { flash('err', 'ID utente mancante'); header('Location: ../users.php'); exit; }

// Impedisci eliminazione dell'ultimo superadmin
$admins = db()->query("SELECT COUNT(*) as c FROM users WHERE role='superadmin'")->fetch();
$target = db()->prepare("SELECT role FROM users WHERE id=?");
$target->execute([$uid]);
$row = $target->fetch();
if (!$row) { flash('err', 'Utente non trovato'); header('Location: ../users.php'); exit; }
if ($row['role'] === 'superadmin' && $admins['c'] <= 1) {
    flash('err', "Impossibile eliminare l'ultimo amministratore"); header('Location: ../users.php'); exit;
}

$uname = db()->prepare("SELECT username FROM users WHERE id=?");
$uname->execute([$uid]);
$urow = $uname->fetch();
db()->prepare("DELETE FROM users WHERE id=?")->execute([$uid]);
auditLog('user_delete', $urow ? $urow['username'] : $uid, "Utente eliminato");
flash('ok', 'Utente eliminato');
header('Location: ../users.php');
exit;
