<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../users.php'); exit;
}

$userId   = trim($_POST['user_id']   ?? '');
$username = trim($_POST['username']  ?? '');
$fullName = trim($_POST['full_name'] ?? '');
$email    = trim($_POST['email']     ?? '');
$role     = $_POST['role']           ?? 'viewer';
$password = $_POST['password']       ?? '';

if (!in_array($role, ['superadmin','operator','viewer'])) {
    flash('err', 'Ruolo non valido'); header('Location: ../users.php'); exit;
}

// Genera avatar dalle iniziali
$words  = explode(' ', $fullName ?: $username);
$avatar = strtoupper(implode('', array_map(function($w) { return isset($w[0]) ? $w[0] : ''; }, array_slice($words, 0, 2))));

if ($userId) {
    // Aggiorna utente esistente
    $fields = ['full_name=?','email=?','role=?','avatar=?'];
    $params = [$fullName, $email, $role, $avatar];
    if ($password) {
        if (strlen($password) < 4) { flash('err', 'Password troppo corta (min. 4 caratteri)'); header('Location: ../users.php'); exit; }
        $fields[] = 'pw_hash=?';
        $params[] = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }
    $params[] = $userId;
    db()->prepare("UPDATE users SET ".implode(',', $fields)." WHERE id=?")->execute($params);
    auditLog('user_save', $username, "Utente '$username' aggiornato");
    flash('ok', 'Utente aggiornato');
} else {
    // Nuovo utente
    if (!$username) { flash('err', 'Username obbligatorio'); header('Location: ../users.php'); exit; }
    if (strlen($password) < 4) { flash('err', 'Password obbligatoria (min. 4 caratteri)'); header('Location: ../users.php'); exit; }
    $id = 'u'.bin2hex(random_bytes(8));
    try {
        db()->prepare(
            "INSERT INTO users (id,username,pw_hash,full_name,email,role,avatar) VALUES (?,?,?,?,?,?,?)"
        )->execute([$id, $username, password_hash($password, PASSWORD_BCRYPT, ['cost'=>12]), $fullName, $email, $role, $avatar]);
        auditLog('user_save', $username, "Utente '$username' creato con ruolo $role");
        flash('ok', 'Utente creato');
    } catch (PDOException $e) {
        if ($e->errorInfo[1] === 1062) flash('err', 'Username già esistente');
        else flash('err', $e->getMessage());
    }
}

header('Location: ../users.php');
