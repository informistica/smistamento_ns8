<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

if (!hash_equals(isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '', $_POST['csrf'] ?? '')) {
    flash('err', 'CSRF token non valido'); header('Location: ../settings.php'); exit;
}

$networks = trim($_POST['allowed_networks'] ?? '');
$checkXff = isset($_POST['check_xff']) ? '1' : '0';

// Valida ogni CIDR inserito
if ($networks !== '') {
    foreach (array_filter(array_map('trim', explode(',', $networks))) as $cidr) {
        // Accetta IP singoli o CIDR
        if (strpos($cidr, '/') !== false) {
            list($ip, $bits) = explode('/', $cidr);
            $maxBits = strpos($ip, ':') !== false ? 128 : 32;
            if (filter_var($ip, FILTER_VALIDATE_IP) === false || !is_numeric($bits) || (int)$bits < 0 || (int)$bits > $maxBits) {
                flash('err', "CIDR non valido: '$cidr' — usa il formato 192.168.1.0/24");
                header('Location: ../settings.php'); exit;
            }
        } else {
            if (filter_var($cidr, FILTER_VALIDATE_IP) === false) {
                flash('err', "IP non valido: '$cidr'");
                header('Location: ../settings.php'); exit;
            }
        }
    }
}

// Controllo di sicurezza: verifica che il proprio IP sia incluso nelle reti consentite
// prima di salvare, per evitare di bloccarsi fuori
if ($networks !== '') {
    $myIp = clientIp();
    $allowed = false;
    foreach (array_filter(array_map('trim', explode(',', $networks))) as $cidr) {
        if (ipInCidr($myIp, $cidr)) { $allowed = true; break; }
    }
    if (!$allowed) {
        flash('err', "Impossibile salvare: il tuo IP ($myIp) non è incluso nelle reti consentite. Rimarresti bloccato fuori.");
        header('Location: ../settings.php'); exit;
    }
}

setSetting('allowed_networks', $networks);
setSetting('check_xff', $checkXff);

auditLog('ip_restriction_save', 'portal',
    $networks ? "Restrizione IP impostata: $networks" : "Restrizione IP rimossa (accesso libero)");

flash('ok', $networks ? 'Restrizione IP salvata' : 'Restrizione IP rimossa — accesso da tutti gli IP');
header('Location: ../settings.php');
exit;
