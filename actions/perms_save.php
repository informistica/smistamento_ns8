<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../users.php'); exit;
}

$userId = trim($_POST['user_id'] ?? '');
if (!$userId) { flash('err', 'ID utente mancante'); header('Location: ../users.php'); exit; }

// Verifica che l'utente esista e non sia superadmin
$st = db()->prepare("SELECT role FROM users WHERE id=?");
$st->execute([$userId]);
$row = $st->fetch();
if (!$row) { flash('err', 'Utente non trovato'); header('Location: ../users.php'); exit; }
if ($row['role'] === 'superadmin') { flash('err', 'I Super Admin hanno già accesso completo'); header('Location: ../users.php'); exit; }

// $_POST['perms'] = [ 'ns_abc' => ['view','toggle'], 'ns_xyz' => ['view','edit','toggle','delete'], ... ]
$perms = $_POST['perms'] ?? [];

db()->beginTransaction();
try {
    // Cancella tutti i permessi esistenti per questo utente
    db()->prepare("DELETE FROM permissions WHERE user_id=?")->execute([$userId]);

    $st = db()->prepare(
        "INSERT INTO permissions (user_id, rule_id, can_view, can_edit, can_toggle, can_delete)
         VALUES (?,?,?,?,?,?)"
    );
    foreach ($perms as $ruleId => $rulePerms) {
        if (!is_array($rulePerms) || empty($rulePerms)) continue;
        $st->execute([
            $userId,
            $ruleId,
            in_array('view',   $rulePerms) ? 1 : 0,
            in_array('edit',   $rulePerms) ? 1 : 0,
            in_array('toggle', $rulePerms) ? 1 : 0,
            in_array('delete', $rulePerms) ? 1 : 0,
        ]);
    }
    db()->commit();
    $nRules = count(array_filter($perms, function($p){ return !empty($p); }));
    auditLog('perms_save', $userId, "Permessi aggiornati per utente $userId: $nRules regole");
    flash('ok', 'Permessi salvati');
} catch (Throwable $e) {
    db()->rollBack();
    flash('err', 'Errore salvataggio permessi: ' . $e->getMessage());
}

header('Location: ../users.php');
