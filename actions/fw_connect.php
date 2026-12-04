<?php
require_once __DIR__ . '/../config.php';
$user = requireLogin();
startSession();

// Fix: valida redirect — accetta solo path locali senza schemi o //
$redirect = $_POST['redirect'] ?? 'index.php';
$redirect = basename($redirect); // rimuove qualsiasi path traversal
if (!preg_match('/^[a-zA-Z0-9_-]+\.php$/', $redirect)) $redirect = 'index.php';

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header("Location: ../" . $redirect); exit;
}

// Solo admin può cambiare host e apiUsername; gli altri usano quelli già configurati
if (isAdmin($user)) {
    $host    = trim($_POST['fw_host']      ?? getSetting('fw_host'));
    $apiUser = trim($_POST['api_username'] ?? getSetting('fw_api_username', 'root'));
} else {
    $host    = getSetting('fw_host');
    $apiUser = getSetting('fw_api_username', 'root');
}
$apiPass = $_POST['api_password'] ?? '';

if (!$host || !$apiUser || !$apiPass) {
    flash('err', 'Compila host, username e password'); header("Location: ../" . $redirect); exit;
}

try {
    $token = nethLogin($host, $apiUser, $apiPass);
    setFwToken($token); // token cifrato nel DB
    // Salva host, username e password cifrata per il rinnovo automatico
    if (isAdmin($user)) {
        setSetting('fw_host', $host);
        setSetting('fw_api_username', $apiUser);
        setFwCredentials($apiUser, $apiPass); // credenziali cifrate per auto-rinnovo
    }
    auditLog('fw_connect', $host, "Connessione al firewall $host riuscita (utente API: $apiUser)");
    flash('ok', 'Connessione al firewall riuscita');
} catch (Exception $e) {
    flash('err', $e->getMessage());
}

header("Location: ../" . $redirect);
exit;
