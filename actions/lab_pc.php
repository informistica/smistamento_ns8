<?php
require_once __DIR__ . '/../config.php';
$user = requireLogin();
startSession();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    flash('err', 'Metodo non consentito');
    header('Location: ../index.php');
    exit;
}

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido');
    header('Location: ../index.php');
    exit;
}

$op     = $_POST['op'] ?? '';
$ruleId = trim($_POST['rule_id'] ?? '');
$mac    = normalizeMac($_POST['mac'] ?? '');

$host  = getSetting('fw_host');
$token = getFwToken();
if ($host && !$token) $token = tryRenewFwToken();

$redirectLab = function(string $rid) {
    header('Location: ../lab.php?rule=' . urlencode($rid));
    exit;
};
$redirectIndex = function() {
    header('Location: ../index.php');
    exit;
};

if (!labsTableExists()) {
    flash('err', 'Tabella labs assente. Applica schema.sql sul database del portale.');
    $redirectIndex();
}

// ── Registrazione laboratori (solo superadmin) ────────────────
if ($op === 'register') {
    if (!isAdmin($user)) {
        flash('err', 'Solo i Super Admin possono registrare i laboratori');
        $redirectIndex();
    }
    if (!$host || !$token) {
        flash('err', 'Firewall non connesso');
        $redirectIndex();
    }
    try {
        $data  = nethUbus($host, $token, 'ns.firewall', 'list-forward-rules', []);
        $rules = $data['rules'] ?? [];
        $existing = labRuleIds();
        $ins = db()->prepare(
            "INSERT INTO labs (rule_id, hostset_id, name, original_rule_json, migrated)
             VALUES (?,?,?,?,0)"
        );
        $n = 0;
        foreach ($rules as $r) {
            $name = $r['name'] ?? '';
            $id   = $r['id'] ?? '';
            if ($id === '' || strpos($name, LAB_NAME_PREFIX) !== 0) continue;
            if (in_array($id, $existing, true)) continue;
            $hostset = $r['ns_src'] ?? '';
            if ($hostset === '') {
                error_log("lab register: regola $id senza ns_src, saltata");
                continue;
            }
            $ins->execute([$id, $hostset, $name, null]);
            $n++;
        }
        auditLog('lab_register', 'labs', "Registrati $n laboratori (prefisso " . LAB_NAME_PREFIX . ")");
        flash('ok', $n ? "Registrati $n laboratori" : 'Nessun nuovo laboratorio da registrare');
    } catch (Exception $e) {
        flash('err', $e->getMessage());
    }
    $redirectIndex();
}

if ($ruleId === '') {
    flash('err', 'Laboratorio non specificato');
    $redirectIndex();
}

$lab = getLab($ruleId);
if (!$lab) {
    flash('err', 'Laboratorio non registrato');
    $redirectIndex();
}

$needToggle = in_array($op, ['block', 'unblock', 'block_all', 'unblock_all'], true);
$needAdmin  = in_array($op, ['migrate', 'restore', 'realign'], true);

if ($needAdmin && !isAdmin($user)) {
    flash('err', 'Solo i Super Admin possono eseguire questa operazione');
    $redirectLab($ruleId);
}

if ($needToggle && !isAdmin($user)) {
    $st = db()->prepare("SELECT can_toggle FROM permissions WHERE user_id=? AND rule_id=?");
    $st->execute([$user['id'], $ruleId]);
    $p = $st->fetch();
    if (!$p || !$p['can_toggle']) {
        flash('err', 'Non hai il permesso di modificare questo laboratorio');
        $redirectLab($ruleId);
    }
}

if (!$host || !$token) {
    flash('err', 'Firewall non connesso');
    $redirectLab($ruleId);
}

try {
    acquireRuleLock($ruleId);

    switch ($op) {
        case 'migrate':
            if ((int)$lab['migrated'] === 1) {
                flash('err', 'Laboratorio già migrato al controllo MAC');
                break;
            }
            $rule = nethFindForwardRule($host, $token, $ruleId);
            // Snapshot originale (come letto) per il ripristino
            $originalJson = json_encode($rule, JSON_UNESCAPED_UNICODE);
            $hostsetForDb = $rule['ns_src'] ?? $lab['hostset_id'];
            $payload = buildFirewallEditPayload($rule, [
                'ns_src'  => null,
                'src_ip'  => [],
                'src_mac' => [LAB_PLACEHOLDER_MAC],
                'enabled' => false,
            ], true);
            applyLabRuleEditThenDb($host, $token, $ruleId, $rule, $payload, function() use ($originalJson, $hostsetForDb, $ruleId) {
                db()->prepare(
                    "UPDATE labs SET original_rule_json=?, migrated=1, hostset_id=COALESCE(NULLIF(hostset_id,''), ?) WHERE rule_id=?"
                )->execute([$originalJson, $hostsetForDb, $ruleId]);
            });
            auditLog('lab_migrate', $lab['name'], "Migrazione controllo MAC per «{$lab['name']}» ($ruleId)");
            flash('ok', 'Laboratorio migrato al controllo MAC (regola disattivata)');
            break;

        case 'restore':
            if ((int)$lab['migrated'] !== 1 || empty($lab['original_rule_json'])) {
                flash('err', 'Nessuno snapshot originale da ripristinare');
                break;
            }
            $original = json_decode($lab['original_rule_json'], true);
            if (!is_array($original)) {
                flash('err', 'Snapshot originale non valido');
                break;
            }
            // Stato attuale sul firewall (per eventuale rollback)
            $before = nethFindForwardRule($host, $token, $ruleId);
            $payload = buildFirewallEditPayload($original, [
                'id'      => $ruleId,
                'enabled' => false, // sempre spenta al ripristino
            ], false);
            // Assicura ns_src dallo snapshot
            if (!empty($original['ns_src'])) {
                $payload['ns_src'] = $original['ns_src'];
                $payload['src_mac'] = [];
            }
            applyLabRuleEditThenDb($host, $token, $ruleId, $before, $payload, function() use ($ruleId) {
                db()->prepare("UPDATE labs SET migrated=0 WHERE rule_id=?")->execute([$ruleId]);
            });
            auditLog('lab_restore', $lab['name'], "Ripristino regola originale per «{$lab['name']}» ($ruleId), disattivata");
            flash('ok', 'Regola originale ripristinata (disattivata)');
            break;

        case 'realign':
            // Solo DB: allinea labs allo stato letto dal firewall. Non scrive sul firewall.
            $beforeLab = $lab;
            $rule = nethFindForwardRule($host, $token, $ruleId);
            $fw = inspectLabFirewallRule($rule);
            if ($fw['mode'] === 'invalid') {
                auditLog(
                    'lab_realign_denied',
                    $lab['name'],
                    "Riallineamento rifiutato per $ruleId: stato firewall non valido — {$fw['reason']}"
                );
                flash('err', "Firewall e database da riallineare ($ruleId): {$fw['reason']}");
                break;
            }
            $newMigrated = ($fw['mode'] === 'mac') ? 1 : 0;
            $newHostset  = $lab['hostset_id'];
            if ($fw['mode'] === 'hostset' && !empty($fw['hostset_id'])) {
                $newHostset = $fw['hostset_id'];
            }

            $stBefore = json_encode([
                'migrated' => (int)$beforeLab['migrated'],
                'hostset_id' => $beforeLab['hostset_id'],
            ], JSON_UNESCAPED_UNICODE);

            db()->prepare(
                "UPDATE labs SET migrated=?, hostset_id=? WHERE rule_id=?"
            )->execute([$newMigrated, $newHostset, $ruleId]);

            $stAfter = json_encode([
                'migrated' => $newMigrated,
                'hostset_id' => $newHostset,
                'fw_mode' => $fw['mode'],
                'fw_enabled' => $fw['enabled'],
                'fw_has_placeholder' => $fw['has_placeholder'],
                'fw_real_macs' => $fw['real_macs'],
            ], JSON_UNESCAPED_UNICODE);

            auditLog(
                'lab_realign',
                $lab['name'],
                "Riallineamento DB←firewall per «{$lab['name']}» ($ruleId). Prima: $stBefore. Dopo: $stAfter"
            );
            flash('ok', "Database allineato al firewall per $ruleId (migrated=$newMigrated)");
            break;

        case 'block':
            if ((int)$lab['migrated'] !== 1) {
                flash('err', 'Laboratorio non ancora migrato al controllo MAC');
                break;
            }
            if ($mac === '' || $mac === LAB_PLACEHOLDER_MAC) {
                flash('err', 'MAC non valido');
                break;
            }
            $pcs = resolveLabPcs($host, $token, $lab['hostset_id']);
            $pcNames = [];
            foreach ($pcs as $pc) $pcNames[$pc['mac']] = $pc['name'];
            if (!isset($pcNames[$mac])) {
                flash('err', 'PC non appartenente a questo laboratorio');
                break;
            }
            $rule = nethFindForwardRule($host, $token, $ruleId);
            $enabled = (bool)($rule['enabled'] ?? false);
            if ($enabled) {
                $macs = realSrcMacs($rule['src_mac'] ?? []);
                if (!in_array($mac, $macs, true)) $macs[] = $mac;
            } else {
                // Regola spenta: non riaccendere la lista vecchia — solo questo PC
                $macs = [$mac];
            }
            $payload = buildFirewallEditPayload($rule, [
                'ns_src'  => null,
                'src_ip'  => [],
                'src_mac' => $macs,
                'enabled' => true,
            ], false);
            applyLabRuleEdit($host, $token, $payload);
            $pcName = $pcNames[$mac];
            auditLog('pc_block', $lab['name'], "Blocco PC «{$pcName}» ($mac) in «{$lab['name']}»");
            flash('ok', "PC «{$pcName}» bloccato");
            break;

        case 'unblock':
            if ((int)$lab['migrated'] !== 1) {
                flash('err', 'Laboratorio non ancora migrato al controllo MAC');
                break;
            }
            if ($mac === '' || $mac === LAB_PLACEHOLDER_MAC) {
                flash('err', 'MAC non valido');
                break;
            }
            $pcs = resolveLabPcs($host, $token, $lab['hostset_id']);
            $pcNames = [];
            foreach ($pcs as $pc) $pcNames[$pc['mac']] = $pc['name'];
            $pcName = $pcNames[$mac] ?? $mac;

            $rule = nethFindForwardRule($host, $token, $ruleId);
            $enabled = (bool)($rule['enabled'] ?? false);
            if (!$enabled) {
                flash('ok', 'Nessun PC bloccato');
                break;
            }
            $macs = array_values(array_filter(realSrcMacs($rule['src_mac'] ?? []), function($m) use ($mac) {
                return $m !== $mac;
            }));
            if ($macs === []) {
                $payload = buildFirewallEditPayload($rule, [
                    'ns_src'  => null,
                    'src_ip'  => [],
                    'src_mac' => [LAB_PLACEHOLDER_MAC],
                    'enabled' => false,
                ], true);
            } else {
                $payload = buildFirewallEditPayload($rule, [
                    'ns_src'  => null,
                    'src_ip'  => [],
                    'src_mac' => $macs,
                    'enabled' => true,
                ], false);
            }
            applyLabRuleEdit($host, $token, $payload);
            auditLog('pc_unblock', $lab['name'], "Sblocco PC «{$pcName}» ($mac) in «{$lab['name']}»");
            flash('ok', "PC «{$pcName}» sbloccato");
            break;

        case 'block_all':
            if ((int)$lab['migrated'] !== 1) {
                flash('err', 'Laboratorio non ancora migrato al controllo MAC');
                break;
            }
            $pcs = resolveLabPcs($host, $token, $lab['hostset_id']);
            $macs = array_column($pcs, 'mac');
            if ($macs === []) {
                flash('err', 'Nessun PC trovato nel laboratorio');
                break;
            }
            $rule = nethFindForwardRule($host, $token, $ruleId);
            $payload = buildFirewallEditPayload($rule, [
                'ns_src'  => null,
                'src_ip'  => [],
                'src_mac' => $macs,
                'enabled' => true,
            ], false);
            applyLabRuleEdit($host, $token, $payload);
            auditLog('lab_block_all', $lab['name'], "Blocco di tutti i PC (" . count($macs) . ") in «{$lab['name']}»");
            flash('ok', 'Tutti i PC del laboratorio sono bloccati');
            break;

        case 'unblock_all':
            if ((int)$lab['migrated'] !== 1) {
                flash('err', 'Laboratorio non ancora migrato al controllo MAC');
                break;
            }
            $rule = nethFindForwardRule($host, $token, $ruleId);
            $payload = buildFirewallEditPayload($rule, [
                'ns_src'  => null,
                'src_ip'  => [],
                'src_mac' => [LAB_PLACEHOLDER_MAC],
                'enabled' => false,
            ], true);
            applyLabRuleEdit($host, $token, $payload);
            auditLog('lab_unblock_all', $lab['name'], "Sblocco di tutti i PC in «{$lab['name']}»");
            flash('ok', 'Tutti i PC del laboratorio sono sbloccati');
            break;

        default:
            flash('err', 'Operazione non riconosciuta');
    }
} catch (Exception $e) {
    flash('err', $e->getMessage());
} finally {
    releaseRuleLock($ruleId);
}

$redirectLab($ruleId);
