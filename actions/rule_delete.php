<?php
require_once __DIR__ . '/../config.php';
$user = requireLogin();
startSession();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../index.php'); exit;
}

$ruleId = $_POST['rule_id'] ?? '';
$host   = getSetting('fw_host');
$token  = getFwToken();
if ($host && !$token) $token = tryRenewFwToken();

if (!$ruleId || !$host || !$token) {
    flash('err', 'Dati mancanti o firewall non connesso'); header('Location: ../index.php'); exit;
}

if (!isAdmin($user)) {
    $st = db()->prepare("SELECT can_delete FROM permissions WHERE user_id=? AND rule_id=?");
    $st->execute([$user['id'], $ruleId]);
    $p = $st->fetch();
    if (!$p || !$p['can_delete']) {
        flash('err', 'Non hai il permesso di eliminare questa regola');
        header('Location: ../index.php'); exit;
    }
}

try {
    nethUbus($host, $token, 'ns.firewall', 'delete-rule', ['id' => $ruleId]);
    nethCommit($host, $token);
    auditLog('rule_delete', $ruleId, "Regola $ruleId eliminata");
    flash('ok', 'Regola eliminata');
} catch (Exception $e) {
    flash('err', $e->getMessage());
}

header('Location: ../index.php');
exit;
