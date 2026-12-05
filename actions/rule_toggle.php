<?php
require_once __DIR__ . '/../config.php';
$user = requireLogin();
startSession();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../index.php'); exit;
}

$ruleId  = $_POST['rule_id'] ?? '';
$enabled = (int)($_POST['enabled'] ?? 0); // 1 = abilita, 0 = disabilita
$host    = getSetting('fw_host');
$token   = getFwToken();
if ($host && !$token) $token = tryRenewFwToken();

if (!$ruleId || !$host || !$token) {
    flash('err', 'Dati mancanti o firewall non connesso'); header('Location: ../index.php'); exit;
}

// Controlla permesso
if (!isAdmin($user)) {
    $st = db()->prepare("SELECT can_toggle FROM permissions WHERE user_id=? AND rule_id=?");
    $st->execute([$user['id'], $ruleId]);
    $p = $st->fetch();
    if (!$p || !$p['can_toggle']) {
        flash('err', 'Non hai il permesso di abilitare/disabilitare questa regola');
        header('Location: ../index.php'); exit;
    }
}

// Qualsiasi regola in labs: solo da actions/lab_pc.php
$lab = getLab($ruleId);
if ($lab) {
    $want = $enabled ? 'abilitazione' : 'disabilitazione';
    auditLog(
        'rule_toggle_denied',
        $ruleId,
        "Tentativo di $want bloccato: regola laboratorio «{$lab['name']}» ($ruleId). Usare lab_pc.php.",
        $user
    );
    flash('err', 'Le regole dei laboratori si gestiscono solo dalla pagina laboratorio (blocca/sblocca PC).');
    header('Location: ../lab.php?rule=' . urlencode($ruleId));
    exit;
}

try {
    $method = $enabled ? 'enable-rule' : 'disable-rule';
    nethUbus($host, $token, 'ns.firewall', $method, ['id' => $ruleId]);
    nethCommit($host, $token);
    $label = $enabled ? 'abilitata' : 'disabilitata';
    auditLog('rule_toggle', $ruleId, "Regola $ruleId $label");
    flash('ok', 'Regola ' . $label);
} catch (Exception $e) {
    flash('err', $e->getMessage());
}

header('Location: ../index.php');
exit;
