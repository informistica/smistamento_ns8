<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../settings.php'); exit;
}

$networks = trim($_POST['allowed_networks'] ?? '');
$proxies  = trim($_POST['trusted_proxies'] ?? '');
$checkXff = isset($_POST['check_xff']) ? '1' : '0';

/** Valida una lista IP/CIDR; restituisce messaggio di errore o null. */
$validateList = function(string $list, string $label) {
    if ($list === '') return null;
    foreach (parseIpList($list) as $cidr) {
        if (strpos($cidr, '/') !== false) {
            list($ip, $bits) = explode('/', $cidr, 2);
            $maxBits = strpos($ip, ':') !== false ? 128 : 32;
            if (filter_var($ip, FILTER_VALIDATE_IP) === false || !is_numeric($bits) || (int)$bits < 0 || (int)$bits > $maxBits) {
                return "$label non valido: '$cidr' — usa il formato 192.168.1.0/24";
            }
        } else {
            if (filter_var($cidr, FILTER_VALIDATE_IP) === false) {
                return "$label non valido: '$cidr' — IP o CIDR richiesto";
            }
        }
    }
    return null;
};

$err = $validateList($networks, 'Rete consentita');
if ($err) {
    flash('err', $err);
    header('Location: ../settings.php');
    exit;
}
$err = $validateList($proxies, 'Proxy fidato');
if ($err) {
    flash('err', $err);
    header('Location: ../settings.php');
    exit;
}

// Controllo di sicurezza: verifica che il proprio IP sia incluso nelle reti consentite
// prima di salvare, per evitare di bloccarsi fuori
if ($networks !== '') {
    $myIp = clientIp();
    $allowed = false;
    foreach (parseIpList($networks) as $cidr) {
        $norm = normalizeCidr($cidr);
        if ($norm !== '' && ipInCidr($myIp, $norm)) { $allowed = true; break; }
    }
    if (!$allowed) {
        flash('err', "Impossibile salvare: il tuo IP ($myIp) non è incluso nelle reti consentite. Rimarresti bloccato fuori.");
        header('Location: ../settings.php'); exit;
    }
}

setSetting('allowed_networks', $networks);
setSetting('check_xff', $checkXff);
setSetting('trusted_proxies', $proxies);

$parts = [];
$parts[] = $networks ? "reti=$networks" : 'reti=nessuna (accesso libero)';
$parts[] = 'check_xff=' . $checkXff;
$parts[] = $proxies !== '' ? "trusted_proxies=$proxies" : 'trusted_proxies=vuoto';
auditLog('ip_restriction_save', 'portal', 'Restrizione IP aggiornata: ' . implode('; ', $parts));

flash('ok', $networks ? 'Restrizione IP salvata' : 'Restrizione IP rimossa — accesso da tutti gli IP');
header('Location: ../settings.php');
exit;
