<?php
require_once __DIR__ . '/../config.php';
$user = requireLogin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../settings.php'); exit;
}

$cur     = $_POST['current_password']  ?? '';
$new     = $_POST['new_password']      ?? '';
$confirm = $_POST['confirm_password']  ?? '';

if (strlen($new) < 4) {
    flash('err', 'La nuova password deve avere almeno 4 caratteri'); header('Location: ../settings.php'); exit;
}
if ($new !== $confirm) {
    flash('err', 'Le password non coincidono'); header('Location: ../settings.php'); exit;
}

$st = db()->prepare("SELECT pw_hash FROM users WHERE id = ?");
$st->execute([$user['id']]);
$row = $st->fetch();

if (!$row || !password_verify($cur, $row['pw_hash'])) {
    flash('err', 'Password attuale non corretta'); header('Location: ../settings.php'); exit;
}

$hash = password_hash($new, PASSWORD_BCRYPT, ['cost' => 12]);
db()->prepare("UPDATE users SET pw_hash = ? WHERE id = ?")->execute([$hash, $user['id']]);

auditLog('change_password', $user['username'], "Password cambiata per '{$user['username']}'");
flash('ok', 'Password cambiata con successo');
header('Location: ../settings.php');
exit;
