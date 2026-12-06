<?php
// ============================================================
//  config.php  —  Funzioni condivise del portale
//
//  Questo file puo' essere aggiornato liberamente.
//  I parametri da personalizzare (DB, porta, ecc.)
//  stanno in config.local.php — non toccarlo mai
//  durante gli aggiornamenti.
// ============================================================

// Carica la configurazione locale (DB, sessione, ecc.)
if (!file_exists(__DIR__ . '/config.local.php')) {
    die('<pre style="font-family:monospace;padding:20px;background:#111;color:#f00">ERRORE: config.local.php non trovato.\nCopia e personalizza config.local.php prima di usare il portale.</pre>');
}
require_once __DIR__ . '/config.local.php';


function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO(
            'mysql:host='.DB_HOST.';port='.DB_PORT.';dbname='.DB_NAME.';charset=utf8mb4',
            DB_USER, DB_PASS,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
             PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
        );
    }
    return $pdo;
}

// ── Sessione PHP ──────────────────────────────────────────────
function startSession(): void {
    if (session_status() === PHP_SESSION_NONE) {
        session_name('ns8portal');
        // PHP 7.3 non supporta 'samesite' come chiave array — workaround: passarlo nel path
        session_set_cookie_params(
            SESSION_TTL,
            '/; SameSite=Lax',
            '',
            isset($_SERVER['HTTPS']),
            true
        );
        session_start();
    }
}

function currentUser(): ?array {
    startSession();
    if (empty($_SESSION['user_id'])) return null;
    $st = db()->prepare("SELECT id, username, full_name, email, role, avatar FROM users WHERE id = ?");
    $st->execute([$_SESSION['user_id']]);
    return $st->fetch() ?: null;
}

function requireLogin(): array {
    $u = currentUser();
    if (!$u) { header('Location: login.php'); exit; }
    // Controlla restrizione IP ad ogni richiesta (non solo al login)
    if (!isIpAllowed()) {
        session_destroy();
        header('Location: login.php?err=ip');
        exit;
    }
    return $u;
}

function requireAdmin(): array {
    $u = requireLogin();
    if ($u['role'] !== 'superadmin') { header('Location: index.php?err=forbidden'); exit; }
    return $u;
}

function isAdmin(?array $u): bool {
    return $u && $u['role'] === 'superadmin';
}

// ── Settings helper ───────────────────────────────────────────
// Cache settings in memoria per evitare query ripetute
function &_settingsCache(): array {
    static $cache = null;
    if ($cache === null) {
        $cache = [];
        try {
            $rows = db()->query("SELECT k, v FROM settings")->fetchAll();
            foreach ($rows as $row) $cache[$row['k']] = $row['v'];
        } catch (Exception $e) { /* DB non ancora pronto durante install */ }
    }
    return $cache;
}

function getSetting(string $k, string $def = ''): string {
    $cache = &_settingsCache();
    return array_key_exists($k, $cache) ? $cache[$k] : $def;
}

function setSetting(string $k, string $v): void {
    db()->prepare("INSERT INTO settings (k,v) VALUES (?,?) ON DUPLICATE KEY UPDATE v=VALUES(v)")
        ->execute([$k, $v]);
    // Aggiorna anche la cache in memoria
    $cache = &_settingsCache();
    $cache[$k] = $v;
}



// ── NethSecurity API proxy ────────────────────────────────────
// Tutte le chiamate al firewall passano dal backend PHP per evitare
// problemi CORS con certificati self-signed nel browser.

// ── Token firewall cifrato nel DB ─────────────────────────────
// Il token JWT di NethSecurity viene cifrato con openssl e salvato
// nella tabella settings, così persiste tra sessioni senza che
// gli utenti non-admin debbano conoscere la password del firewall.
// La chiave di cifratura è derivata dal DB_PASS — non perfetta
// per produzione enterprise, ma adeguata per questo contesto.

function fwEncryptKey(): string {
    // PBKDF2 per derivare una chiave robusta anche da password semplici
    return hash_pbkdf2('sha256', DB_PASS, DB_NAME . DB_USER . 'ns8fw', 10000, 32, true);
}

function fwHmacKey(): string {
    return hash_pbkdf2('sha256', DB_PASS, DB_USER . DB_NAME . 'ns8hmac', 10000, 32, true);
}

function getFwToken(): ?string {
    $enc = getSetting('fw_token_enc', '');
    if (!$enc) return null;
    $data = base64_decode($enc);
    // Struttura: IV(16) + HMAC(32) + ciphertext
    if ($data === false || strlen($data) < 48) return null;
    $iv     = substr($data, 0, 16);
    $hmac   = substr($data, 16, 32);
    $cipher = substr($data, 48);
    // Verifica HMAC prima di decifrare (Encrypt-then-MAC)
    $expected = hash_hmac('sha256', $iv . $cipher, fwHmacKey(), true);
    if (!hash_equals($expected, $hmac)) return null; // tampered
    $token = openssl_decrypt($cipher, 'AES-256-CBC', fwEncryptKey(), OPENSSL_RAW_DATA, $iv);
    return ($token !== false && $token !== '') ? $token : null;
}

function setFwToken(string $token): void {
    $iv     = openssl_random_pseudo_bytes(16);
    $cipher = openssl_encrypt($token, 'AES-256-CBC', fwEncryptKey(), OPENSSL_RAW_DATA, $iv);
    $hmac   = hash_hmac('sha256', $iv . $cipher, fwHmacKey(), true);
    setSetting('fw_token_enc', base64_encode($iv . $hmac . $cipher));
}

function clearFwToken(): void {
    setSetting('fw_token_enc', '');
}



// ── Credenziali API firewall cifrate nel DB ───────────────────
// Necessarie per il rinnovo automatico del token quando scade.

function getFwCredentials(): ?array {
    $enc = getSetting('fw_creds_enc', '');
    if (!$enc) return null;
    $data = base64_decode($enc);
    if ($data === false || strlen($data) < 48) return null;
    $iv     = substr($data, 0, 16);
    $hmac   = substr($data, 16, 32);
    $cipher = substr($data, 48);
    $key    = hash_pbkdf2('sha256', DB_PASS, DB_NAME . DB_USER . 'ns8creds', 10000, 32, true);
    $hmacKey= hash_pbkdf2('sha256', DB_PASS, DB_USER . DB_NAME . 'ns8credshmac', 10000, 32, true);
    $expected = hash_hmac('sha256', $iv . $cipher, $hmacKey, true);
    if (!hash_equals($expected, $hmac)) return null;
    $plain = openssl_decrypt($cipher, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    if (!$plain) return null;
    return json_decode($plain, true);
}

function setFwCredentials(string $username, string $password): void {
    $key    = hash_pbkdf2('sha256', DB_PASS, DB_NAME . DB_USER . 'ns8creds', 10000, 32, true);
    $hmacKey= hash_pbkdf2('sha256', DB_PASS, DB_USER . DB_NAME . 'ns8credshmac', 10000, 32, true);
    $iv     = openssl_random_pseudo_bytes(16);
    $plain  = json_encode(['username' => $username, 'password' => $password]);
    $cipher = openssl_encrypt($plain, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    $hmac   = hash_hmac('sha256', $iv . $cipher, $hmacKey, true);
    setSetting('fw_creds_enc', base64_encode($iv . $hmac . $cipher));
}

function clearFwCredentials(): void {
    setSetting('fw_creds_enc', '');
}

// Tenta il rinnovo automatico del token usando le credenziali salvate.
// Restituisce il nuovo token oppure null se le credenziali non sono disponibili.
function tryRenewFwToken(): ?string {
    $creds = getFwCredentials();
    $host  = getSetting('fw_host');
    if (!$creds || !$host) return null;
    try {
        $token = nethLogin($host, $creds['username'], $creds['password']);
        setFwToken($token);
        error_log("ns8-portal: token firewall rinnovato automaticamente");
        return $token;
    } catch (Exception $e) {
        error_log("ns8-portal: rinnovo automatico token fallito: " . $e->getMessage());
        return null;
    }
}

function nethLogin(string $host, string $username, string $password): string {
    $url = rtrim($host, '/') . '/api/login';
    $ch  = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode(['username' => $username, 'password' => $password]),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_TIMEOUT        => 10,
    ]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);
    if ($err) throw new RuntimeException("Connessione fallita: $err");
    $json = json_decode($body, true);
    if ($code >= 400) throw new RuntimeException($json['message'] ?? "HTTP $code — credenziali errate?");
    $token = $json['token'] ?? $json['data']['token'] ?? null;
    if (!$token) throw new RuntimeException("Token non ricevuto dal firewall");
    return $token;
}

// Applica le modifiche UCI a NethSecurity.
// $changes = array delle sezioni UCI modificate, es. ['firewall']
function nethCommit(string $host, string $token, array $changes = ['firewall']): void {
    try {
        nethUbus($host, $token, 'ns.commit', 'commit', ['changes' => $changes]);
    } catch (Exception $e) {
        // Il commit fallisce silenziosamente se non ci sono modifiche pendenti
        // o se la versione di NethSecurity non supporta questo payload —
        // non blocchiamo l'operazione principale per questo.
        error_log("nethCommit warning: " . $e->getMessage());
    }
}

function nethListRules(string $host, string $token): array {
    $rules = [];
    foreach (['forward', 'input', 'output'] as $type) {
        try {
            // Rileggi il token dal DB ad ogni iterazione:
            // se nethUbus ha rinnovato il token durante la prima chiamata,
            // le iterazioni successive useranno quello aggiornato
            $currentToken = getFwToken() ?: $token;
            $data = nethUbus($host, $currentToken, 'ns.firewall', "list-{$type}-rules", []);
            foreach (isset($data['rules']) ? $data['rules'] : [] as $r) {
                $r['_type'] = $type;
                $rules[]    = $r;
            }
        } catch (Exception $e) {
            $msg = $e->getMessage();
            // Rilancia solo se è un errore di autenticazione non risolto
            if (stripos($msg, 'Token scaduto') !== false || stripos($msg, 'rinnovo automatico') !== false) {
                throw $e;
            }
            // Ignora errori di tipo non disponibile su questa versione di NethSecurity
        }
    }
    return $rules;
}

// Esegue una chiamata ubus verso NethSecurity.
// Il token viene sempre letto dal DB — mai passato come parametro —
// così il rinnovo automatico funziona in modo trasparente.
// $tokenOverride è usato solo internamente dopo un rinnovo.
function nethUbus(string $host, string $token, string $path, string $method, array $payload = [], bool $isRetry = false): array {
    $url = rtrim($host, '/') . '/api/ubus/call';
    $ch  = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode(['path' => $path, 'method' => $method, 'payload' => $payload]),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json', "Authorization: Bearer $token"],
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_TIMEOUT        => 15,
    ]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);

    if ($err) throw new RuntimeException("cURL: $err");

    $json      = $body ? json_decode($body, true) : [];
    $innerCode = isset($json['code']) ? (int)$json['code'] : 200;
    $innerMsg  = isset($json['data']['message']) ? $json['data']['message']
               : (isset($json['message']) ? $json['message'] : '');

    // Rileva token scaduto/non valido in tutti i modi che NethSecurity può segnalarlo:
    // HTTP 401/403, oppure HTTP 200 con code interno 401/403,
    // oppure HTTP 200 con message che contiene parole chiave di autenticazione
    $isAuthError = ($code === 401 || $code === 403)
        || ($innerCode === 401 || $innerCode === 403)
        || (stripos($innerMsg, 'token') !== false && $innerCode !== 200)
        || (stripos($innerMsg, 'unauthorized') !== false)
        || (stripos($innerMsg, 'invalid token') !== false)
        || (stripos($innerMsg, 'jwt') !== false && $innerCode !== 200);

    if ($isAuthError && !$isRetry) {
        // Tenta rinnovo automatico (una sola volta — $isRetry=true evita loop infiniti)
        $newToken = tryRenewFwToken();
        if ($newToken) {
            return nethUbus($host, $newToken, $path, $method, $payload, true);
        }
        throw new RuntimeException("Token scaduto — rinnovo automatico non disponibile. Riconfigura la connessione nelle Impostazioni.");
    }

    if ($code >= 400 && !$isAuthError) {
        throw new RuntimeException($innerMsg ?: "HTTP $code");
    }

    if ($innerCode !== 200) {
        throw new RuntimeException($innerMsg ?: "Errore API (code $innerCode)");
    }

    return isset($json['data']) ? $json['data'] : (isset($json) ? $json : []);
}


// ── IP / CIDR helpers ─────────────────────────────────────────
/** Spezza una lista "a,b,c" in voci non vuote trimmate. */
function parseIpList(string $list): array {
    return array_values(array_filter(array_map('trim', explode(',', $list)), function($v) {
        return $v !== '';
    }));
}

/**
 * Normalizza una voce IP/CIDR per ipInCidr: IP nudo → /32 (IPv4) o /128 (IPv6).
 * Restituisce '' se l'IP non è valido.
 */
function normalizeCidr(string $entry): string {
    $entry = trim($entry);
    if ($entry === '') return '';
    if (strpos($entry, '/') === false) {
        if (filter_var($entry, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) return $entry . '/32';
        if (filter_var($entry, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) return $entry . '/128';
        return '';
    }
    list($ip, $bits) = explode('/', $entry, 2);
    $ip = trim($ip);
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) return '';
    return $ip . '/' . $bits;
}

function ipInTrustedProxies(string $ip, array $proxies): bool {
    if ($ip === '' || $ip === '?' || filter_var($ip, FILTER_VALIDATE_IP) === false) return false;
    foreach ($proxies as $entry) {
        $cidr = normalizeCidr($entry);
        if ($cidr === '') continue;
        if (ipInCidr($ip, $cidr)) return true;
    }
    return false;
}

// ── IP del client (X-Forwarded-For solo da proxy fidati) ──────
function clientIp(): string {
    $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '';
    if (filter_var($remoteAddr, FILTER_VALIDATE_IP) === false) return '?';

    $checkXff = getSetting('check_xff', '0') === '1';
    $proxies  = parseIpList(getSetting('trusted_proxies', ''));

    // XFF solo se abilitato, lista proxy non vuota, e REMOTE_ADDR è un proxy fidato
    if (!$checkXff || $proxies === [] || !ipInTrustedProxies($remoteAddr, $proxies)) {
        return $remoteAddr;
    }

    $xff = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
    if ($xff === '') return $remoteAddr;

    // Catena da destra a sinistra: salta IP non validi e proxy fidati
    $parts = array_reverse(parseIpList($xff));
    foreach ($parts as $xip) {
        if (filter_var($xip, FILTER_VALIDATE_IP) === false) continue;
        if (ipInTrustedProxies($xip, $proxies)) continue;
        return $xip;
    }
    return $remoteAddr;
}

// ── Controlla se l'IP del client è nei range consentiti ───────
// $networks = stringa CIDR separata da virgole, es. "192.168.1.0/24,10.8.0.0/24"
// Restituisce true se non ci sono restrizioni o se l'IP è consentito.
function isIpAllowed(): bool {
    $networks = trim(getSetting('allowed_networks', ''));
    if ($networks === '') return true; // nessuna restrizione

    $ip = clientIp();
    foreach (parseIpList($networks) as $cidr) {
        $norm = normalizeCidr($cidr);
        if ($norm !== '' && ipInCidr($ip, $norm)) return true;
    }
    return false;
}

function ipInCidr(string $ip, string $cidr): bool {
    // Accetta ancora IP nudi, ma clientIp/trusted_proxies passano già CIDR normalizzati
    if (strpos($cidr, '/') === false) return $ip === $cidr; // IP singolo
    list($subnet, $bits) = explode('/', $cidr);
    $bits = (int)$bits;
    // Supporta IPv4 e IPv6
    if (strpos($ip, ':') !== false || strpos($subnet, ':') !== false) {
        // IPv6
        $ipBin     = inet_pton($ip);
        $subnetBin = inet_pton($subnet);
        if ($ipBin === false || $subnetBin === false) return false;
        $ipBits     = '';
        for ($i = 0; $i < strlen($ipBin);  $i++) $ipBits     .= str_pad(decbin(ord($ipBin[$i])),     8, '0', STR_PAD_LEFT);
        $subnetBits = '';
        for ($i = 0; $i < strlen($subnetBin); $i++) $subnetBits .= str_pad(decbin(ord($subnetBin[$i])), 8, '0', STR_PAD_LEFT);
        return substr($ipBits, 0, $bits) === substr($subnetBits, 0, $bits);
    } else {
        // IPv4
        if (ip2long($ip) === false || ip2long($subnet) === false) return false;
        $mask = $bits > 0 ? (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF : 0;
        return (ip2long($ip) & $mask) === (ip2long($subnet) & $mask);
    }
}

// ── Audit log ─────────────────────────────────────────────────
function auditLog(string $action, string $target, string $detail, array $user = []): void {
    try {
        $uid      = $user['id']       ?? ($_SESSION['user_id'] ?? '');
        $username = $user['username'] ?? '';
        // Se non ho username, lo cerco dalla sessione
        if (!$username && $uid) {
            $st = db()->prepare("SELECT username FROM users WHERE id=?");
            $st->execute([$uid]);
            $row = $st->fetch();
            $username = $row ? $row['username'] : $uid;
        }
        db()->prepare(
            "INSERT INTO audit_log (user_id, username, action, target, detail, ip)
             VALUES (?,?,?,?,?,?)"
        )->execute([$uid, $username, $action, $target, $detail, clientIp()]);
    } catch (Exception $e) {
        error_log("auditLog error: " . $e->getMessage());
    }
}

// ── UI helpers ────────────────────────────────────────────────
function portalTitle(): string {
    return htmlspecialchars(getSetting('portal_title', 'NethSecurity 8 Portal'));
}

function flash(string $key, string $msg = null): ?string {
    startSession();
    if ($msg !== null) { $_SESSION['flash'][$key] = $msg; return null; }
    $v = $_SESSION['flash'][$key] ?? null;
    unset($_SESSION['flash'][$key]);
    return $v;
}

// ── Inizializzazione primo avvio ──────────────────────────────
// Crea l'utente admin se non esiste (utile senza install.php)
function ensureAdminExists(): void {
    try {
        $c = db()->query("SELECT COUNT(*) as n FROM users")->fetch();
        if ($c['n'] == 0) {
            // Usa una password casuale se non configurata — l'admin dovrà
            // usare install.php per impostare la password corretta
            $randomPw = bin2hex(random_bytes(16));
            db()->prepare(
                "INSERT INTO users (id, username, pw_hash, full_name, role, avatar)
                 VALUES ('u001','admin',?,'Amministratore','superadmin','AS')"
            )->execute([password_hash($randomPw, PASSWORD_BCRYPT, ['cost'=>12])]);
            error_log("ns8-portal: utente admin creato con password casuale. Esegui install.php per impostarla.");
        }
    } catch (Exception $e) { /* DB non pronto */ }
}

// ── Laboratori / controllo MAC ────────────────────────────────
// MAC locale inesistente: evita regole senza sorgente (che bloccherebbero tutta la LAN
// se accese dall'interfaccia di NethSecurity). Non mostrarlo in pagina.
const LAB_PLACEHOLDER_MAC = '02:00:00:00:00:00';
const LAB_NAME_PREFIX     = 'Drop-Lab';

function labsTableExists(): bool {
    try {
        db()->query("SELECT 1 FROM labs LIMIT 1");
        return true;
    } catch (Exception $e) {
        return false;
    }
}

function getLab(string $ruleId): ?array {
    if (!labsTableExists()) return null;
    $st = db()->prepare("SELECT * FROM labs WHERE rule_id=?");
    $st->execute([$ruleId]);
    $row = $st->fetch();
    return $row ?: null;
}

function listLabs(): array {
    if (!labsTableExists()) return [];
    return db()->query("SELECT * FROM labs ORDER BY name")->fetchAll();
}

function labRuleIds(): array {
    return array_column(listLabs(), 'rule_id');
}

function normalizeMac(string $mac): string {
    return strtolower(trim($mac));
}

function flattenAddressList($list): array {
    if (!is_array($list)) {
        if ($list === null || $list === '') return [];
        return [(string)$list];
    }
    $out = [];
    foreach ($list as $item) {
        if (is_array($item)) {
            $v = $item['value'] ?? '';
            if ($v !== '' && $v !== null) $out[] = (string)$v;
        } elseif ($item !== null && $item !== '') {
            $out[] = (string)$item;
        }
    }
    return $out;
}

function realSrcMacs(array $macs): array {
    $out = [];
    foreach ($macs as $m) {
        $m = normalizeMac((string)$m);
        if ($m === '' || $m === LAB_PLACEHOLDER_MAC) continue;
        if (!in_array($m, $out, true)) $out[] = $m;
    }
    return $out;
}

function withPlaceholderMacs(array $macs): array {
    $real = realSrcMacs($macs);
    return $real ?: [LAB_PLACEHOLDER_MAC];
}

function isOnlyPlaceholderMacs(array $macs): bool {
    return realSrcMacs($macs) === [];
}

function buildFirewallEditPayload(array $rule, array $changes = [], bool $ensurePlaceholder = false): array {
    $srcIp  = flattenAddressList($changes['src_ip']  ?? $rule['src_ip']  ?? []);
    $destIp = flattenAddressList($changes['dest_ip'] ?? $rule['dest_ip'] ?? []);
    $macs   = array_key_exists('src_mac', $changes)
        ? (array)$changes['src_mac']
        : (array)($rule['src_mac'] ?? []);
    $macs = array_map('normalizeMac', $macs);
    $macs = array_values(array_filter($macs, function($m) { return $m !== ''; }));
    if ($ensurePlaceholder) {
        $macs = withPlaceholderMacs($macs);
    }

    $nsService = array_key_exists('ns_service', $changes)
        ? $changes['ns_service']
        : ($rule['ns_service'] ?? '*');
    if ($nsService === '' || $nsService === null) $nsService = '*';

    $proto = $changes['proto'] ?? $rule['proto'] ?? [];
    if (!is_array($proto)) $proto = $proto !== '' && $proto !== null ? [(string)$proto] : [];

    $destPort = $changes['dest_port'] ?? $rule['dest_port'] ?? [];
    if (is_string($destPort)) {
        $destPort = trim($destPort) === '' ? [] : preg_split('/\s+/', trim($destPort));
    } elseif (!is_array($destPort)) {
        $destPort = [];
    }
    $destPort = array_values(array_map('strval', $destPort));

    $nsTag = $changes['ns_tag'] ?? $rule['ns_tag'] ?? [];
    if (!is_array($nsTag)) $nsTag = $nsTag !== '' && $nsTag !== null ? [(string)$nsTag] : [];

    $enabled = array_key_exists('enabled', $changes)
        ? (bool)$changes['enabled']
        : (bool)($rule['enabled'] ?? true);
    $log = array_key_exists('log', $changes)
        ? (bool)$changes['log']
        : (bool)($rule['log'] ?? false);

    $payload = [
        'id'         => $changes['id']   ?? $rule['id'],
        'name'       => $changes['name'] ?? ($rule['name'] ?? ''),
        'src'        => $changes['src']  ?? ($rule['src'] ?? ''),
        'src_ip'     => $srcIp,
        'dest'       => $changes['dest'] ?? ($rule['dest'] ?? ''),
        'dest_ip'    => $destIp,
        'proto'      => $proto,
        'dest_port'  => $destPort,
        'target'     => $changes['target'] ?? ($rule['target'] ?? 'DROP'),
        'ns_service' => $nsService,
        'enabled'    => $enabled,
        'log'        => $log,
        'ns_tag'     => $nsTag,
        'src_mac'    => $macs,
    ];

    // ns_src: omesso o vuoto → cancellato su UCI. Non passare stringa vuota se si usa src_mac.
    if (array_key_exists('ns_src', $changes)) {
        if ($changes['ns_src']) $payload['ns_src'] = $changes['ns_src'];
    } elseif (!empty($rule['ns_src']) && empty($macs)) {
        $payload['ns_src'] = $rule['ns_src'];
    }

    if (array_key_exists('ns_dst', $changes)) {
        if ($changes['ns_dst']) $payload['ns_dst'] = $changes['ns_dst'];
    } elseif (!empty($rule['ns_dst'])) {
        $payload['ns_dst'] = $rule['ns_dst'];
    }

    if (array_key_exists('ns_link', $changes)) {
        if ($changes['ns_link']) $payload['ns_link'] = $changes['ns_link'];
    } elseif (!empty($rule['ns_link'])) {
        $payload['ns_link'] = $rule['ns_link'];
    }

    return $payload;
}

function assertRuleNotWideOpen(array $payload): void {
    if (empty($payload['enabled'])) return;
    $hasNsSrc = !empty($payload['ns_src']);
    $hasSrcIp = !empty($payload['src_ip']);
    $realMacs = realSrcMacs($payload['src_mac'] ?? []);
    if (!$hasNsSrc && !$hasSrcIp && $realMacs === []) {
        throw new RuntimeException(
            'Operazione rifiutata: una regola attiva senza sorgente (IP, oggetto o MAC reale) ' .
            'bloccherebbe tutta la LAN.'
        );
    }
}

function acquireRuleLock(string $ruleId, int $timeout = 15): void {
    $name = 'lab_rule_' . substr(md5($ruleId), 0, 24);
    $st = db()->prepare('SELECT GET_LOCK(?, ?)');
    $st->execute([$name, $timeout]);
    if ((int)$st->fetchColumn() !== 1) {
        throw new RuntimeException('Laboratorio occupato da un\'altra operazione. Riprova tra poco.');
    }
}

function releaseRuleLock(string $ruleId): void {
    $name = 'lab_rule_' . substr(md5($ruleId), 0, 24);
    try {
        $st = db()->prepare('SELECT RELEASE_LOCK(?)');
        $st->execute([$name]);
    } catch (Exception $e) {
        error_log('releaseRuleLock: ' . $e->getMessage());
    }
}

function nethUciChanges(string $host, string $token, string $config = 'firewall'): array {
    $data = nethUbus($host, $token, 'uci', 'changes', ['config' => $config]);
    $changes = $data['changes'] ?? $data;
    return is_array($changes) ? $changes : [];
}

function nethUciRevert(string $host, string $token, string $config = 'firewall'): void {
    nethUbus($host, $token, 'uci', 'revert', ['config' => $config]);
}

function nethCommitOrFail(string $host, string $token, array $changes = ['firewall']): void {
    // ns.commit itera le chiavi di changes; con lista PHP ["firewall"] funziona come un solo DB
    $payloadChanges = [];
    foreach ($changes as $k => $v) {
        if (is_int($k)) {
            $payloadChanges[$v] = [];
        } else {
            $payloadChanges[$k] = $v;
        }
    }
    nethUbus($host, $token, 'ns.commit', 'commit', ['changes' => $payloadChanges]);
}

function nethFindForwardRule(string $host, string $token, string $ruleId): array {
    $data = nethUbus($host, $token, 'ns.firewall', 'list-forward-rules', []);
    foreach ($data['rules'] ?? [] as $r) {
        if (($r['id'] ?? '') === $ruleId) return $r;
    }
    throw new RuntimeException("Regola $ruleId non trovata sul firewall");
}

function nethFindRule(string $host, string $token, string $ruleId): array {
    foreach (['list-forward-rules', 'list-input-rules', 'list-output-rules'] as $method) {
        try {
            $data = nethUbus($host, $token, 'ns.firewall', $method, []);
            foreach ($data['rules'] ?? [] as $r) {
                if (($r['id'] ?? '') === $ruleId) return $r;
            }
        } catch (Exception $e) {
            // tipo non disponibile su questa versione
        }
    }
    throw new RuntimeException("Regola $ruleId non trovata sul firewall");
}

function nethListStaticLeases(string $host, string $token): array {
    $data = nethUbus($host, $token, 'ns.dhcp', 'list-static-leases', []);
    return $data['leases'] ?? [];
}

function nethListHosts(string $host, string $token): array {
    $data = nethUbus($host, $token, 'ns.objects', 'list-hosts', []);
    return $data['values'] ?? [];
}

function findHostSetMembers(string $host, string $token, string $hostsetId): array {
    $hosts = nethListHosts($host, $token);
    foreach ($hosts as $h) {
        $id = $h['id'] ?? '';
        // Accetta sia "objects/ns_xxx" sia "ns_xxx"
        if ($id === $hostsetId || $id === 'objects/' . $hostsetId || 'objects/' . $id === $hostsetId) {
            $members = $h['ipaddr'] ?? [];
            return is_array($members) ? $members : [];
        }
    }
    throw new RuntimeException("Host set non trovato: $hostsetId");
}

function resolveLabPcs(string $host, string $token, string $hostsetId): array {
    $members = findHostSetMembers($host, $token, $hostsetId);
    $leases  = nethListStaticLeases($host, $token);
    $byLease = [];
    foreach ($leases as $l) {
        $lid = $l['lease'] ?? '';
        if ($lid !== '') $byLease['dhcp/' . $lid] = $l;
        if ($lid !== '') $byLease[$lid] = $l;
    }

    $pcs = [];
    foreach ($members as $ref) {
        $ref = (string)$ref;
        $lease = $byLease[$ref] ?? null;
        if (!$lease && strpos($ref, 'dhcp/') === 0) {
            $lease = $byLease[substr($ref, 5)] ?? null;
        }
        if ($lease) {
            $mac = normalizeMac($lease['macaddr'] ?? '');
            if ($mac === '' || $mac === LAB_PLACEHOLDER_MAC) continue;
            $pcs[] = [
                'name'     => $lease['hostname'] ?: ($lease['description'] ?: $mac),
                'ip'       => $lease['ipaddr'] ?? '',
                'mac'      => $mac,
                'lease_id' => $lease['lease'] ?? '',
            ];
            continue;
        }
        // Riferimento non risolto come lease: se è un IP letterale, salta (serve il MAC)
        // Altri oggetti non espansi vengono ignorati con log
        error_log("resolveLabPcs: membro non risolto come lease statico: $ref");
    }

    usort($pcs, function($a, $b) {
        return strnatcasecmp($a['name'], $b['name']);
    });
    return $pcs;
}

/**
 * Scrive una regola laboratorio (edit-rule) con controllo modifiche in sospeso e revert su errore.
 * Non abilita mai una regola senza MAC reali (assertRuleNotWideOpen).
 */
function applyLabRuleEdit(string $host, string $token, array $payload): void {
    assertRuleNotWideOpen($payload);

    try {
        $pending = nethUciChanges($host, $token, 'firewall');
    } catch (Exception $e) {
        throw new RuntimeException(
            'Impossibile verificare le modifiche in sospeso sul firewall (' . $e->getMessage() . '). ' .
            'Operazione annullata: non si applica alla cieca.'
        );
    }
    if (!empty($pending)) {
        throw new RuntimeException(
            'Sul firewall ci sono modifiche non ancora applicate. ' .
            'Apri l\'interfaccia di NethSecurity, applicale oppure scartale, poi riprova dal portale.'
        );
    }

    try {
        nethUbus($host, $token, 'ns.firewall', 'edit-rule', $payload);
    } catch (Exception $e) {
        try { nethUciRevert($host, $token, 'firewall'); } catch (Exception $re) {
            error_log('uci revert dopo edit-rule fallito: ' . $re->getMessage());
        }
        throw $e;
    }

    try {
        nethCommitOrFail($host, $token, ['firewall']);
    } catch (Exception $e) {
        try { nethUciRevert($host, $token, 'firewall'); } catch (Exception $re) {
            error_log('uci revert dopo commit fallito: ' . $re->getMessage());
        }
        throw new RuntimeException('Commit fallito, modifica annullata: ' . $e->getMessage());
    }
}

/**
 * Inferisce se la regola sul firewall è in modalità MAC (controllo PC) o host set.
 * Restituisce: mode = 'mac'|'hostset'|'invalid', reason, has_placeholder, enabled, real_macs.
 */
function inspectLabFirewallRule(array $rule): array {
    $nsSrc   = trim((string)($rule['ns_src'] ?? ''));
    $srcIp   = flattenAddressList($rule['src_ip'] ?? []);
    $macs    = array_map('normalizeMac', (array)($rule['src_mac'] ?? []));
    $macs    = array_values(array_filter($macs, function($m) { return $m !== ''; }));
    $real    = realSrcMacs($macs);
    $hasPh   = in_array(LAB_PLACEHOLDER_MAC, $macs, true);
    $enabled = (bool)($rule['enabled'] ?? false);

    // Senza sorgente → pericoloso (LAN aperta se abilitata, o già aperta)
    if ($nsSrc === '' && $srcIp === [] && $macs === []) {
        return [
            'mode' => 'invalid',
            'reason' => 'Regola senza sorgente (né host set, né IP, né MAC): rischia di bloccare tutta la LAN. Controlla a mano su NethSecurity.',
            'has_placeholder' => false,
            'enabled' => $enabled,
            'real_macs' => [],
        ];
    }

    if ($macs !== [] && $nsSrc === '') {
        return [
            'mode' => 'mac',
            'reason' => '',
            'has_placeholder' => $hasPh,
            'enabled' => $enabled,
            'real_macs' => $real,
        ];
    }

    if ($nsSrc !== '') {
        return [
            'mode' => 'hostset',
            'reason' => '',
            'has_placeholder' => $hasPh,
            'enabled' => $enabled,
            'real_macs' => $real,
            'hostset_id' => $nsSrc,
        ];
    }

    // Solo src_ip letterali, senza ns_src né mac — non è lo stato atteso di un lab
    return [
        'mode' => 'invalid',
        'reason' => 'Stato firewall non riconosciuto per un laboratorio (solo src_ip senza host set né MAC). Controlla a mano su NethSecurity.',
        'has_placeholder' => $hasPh,
        'enabled' => $enabled,
        'real_macs' => $real,
    ];
}

/**
 * Confronta labs.migrated / hostset con lo stato reale della regola sul firewall.
 * @return array{ok:bool,misaligned:bool,invalid:bool,message:string,fw:array}
 */
function labDbFirewallAlignment(array $lab, array $rule): array {
    $fw = inspectLabFirewallRule($rule);
    $dbMigrated = (int)($lab['migrated'] ?? 0) === 1;

    if ($fw['mode'] === 'invalid') {
        return [
            'ok' => false,
            'misaligned' => true,
            'invalid' => true,
            'message' => 'Firewall e database da riallineare (' . ($lab['rule_id'] ?? '') . '): ' . $fw['reason'],
            'fw' => $fw,
        ];
    }

    $fwMigrated = ($fw['mode'] === 'mac');
    if ($dbMigrated !== $fwMigrated) {
        return [
            'ok' => false,
            'misaligned' => true,
            'invalid' => false,
            'message' => 'Firewall e database da riallineare (' . ($lab['rule_id'] ?? '') . '): '
                . 'DB migrated=' . ($dbMigrated ? '1' : '0') . ', firewall in modalità '
                . ($fwMigrated ? 'MAC' : 'host set') . '.',
            'fw' => $fw,
        ];
    }

    // Migrato: deve avere almeno il segnaposto se nessun MAC reale (lista mai vuota)
    if ($fwMigrated && $fw['real_macs'] === [] && empty($fw['has_placeholder'])) {
        return [
            'ok' => false,
            'misaligned' => true,
            'invalid' => true,
            'message' => 'Firewall e database da riallineare (' . ($lab['rule_id'] ?? '') . '): '
                . 'modalità MAC senza segnaposto né MAC reali. Controlla a mano su NethSecurity.',
            'fw' => $fw,
        ];
    }

    // Non migrato: hostset_id in DB dovrebbe coincidere con ns_src (se entrambi presenti)
    if (!$fwMigrated && !empty($lab['hostset_id']) && !empty($fw['hostset_id'])
        && $lab['hostset_id'] !== $fw['hostset_id']
        && $lab['hostset_id'] !== 'objects/' . $fw['hostset_id']
        && 'objects/' . $lab['hostset_id'] !== $fw['hostset_id']) {
        return [
            'ok' => false,
            'misaligned' => true,
            'invalid' => false,
            'message' => 'Firewall e database da riallineare (' . ($lab['rule_id'] ?? '') . '): '
                . 'host set diverso (DB ' . $lab['hostset_id'] . ' vs firewall ' . $fw['hostset_id'] . ').',
            'fw' => $fw,
        ];
    }

    return [
        'ok' => true,
        'misaligned' => false,
        'invalid' => false,
        'message' => '',
        'fw' => $fw,
    ];
}

/**
 * Applica edit sul firewall, poi esegue $dbUpdate.
 * Se il DB fallisce, tenta il rollback della regola allo stato $beforeRule.
 */
function applyLabRuleEditThenDb(string $host, string $token, string $ruleId, array $beforeRule, array $newPayload, callable $dbUpdate): void {
    $rollbackPayload = buildFirewallEditPayload($beforeRule, [
        'id' => $ruleId,
    ], false);
    // Se lo stato precedente era host set, assicurati ns_src
    if (!empty($beforeRule['ns_src'])) {
        $rollbackPayload['ns_src'] = $beforeRule['ns_src'];
        // in host-set mode tipicamente niente src_mac
        if (empty($beforeRule['src_mac'])) {
            $rollbackPayload['src_mac'] = [];
        }
    }

    applyLabRuleEdit($host, $token, $newPayload);

    try {
        $dbUpdate();
    } catch (Exception $dbEx) {
        $rolledBack = false;
        $rollbackErr = '';
        try {
            applyLabRuleEdit($host, $token, $rollbackPayload);
            $rolledBack = true;
        } catch (Exception $re) {
            $rollbackErr = $re->getMessage();
            error_log("lab rollback firewall fallito ($ruleId): " . $rollbackErr);
        }

        $detail = "UPDATE labs fallito dopo commit firewall per $ruleId. "
            . "Errore DB: " . $dbEx->getMessage() . ". "
            . ($rolledBack
                ? 'Regola sul firewall ripristinata allo stato precedente.'
                : "Rollback firewall fallito: $rollbackErr");
        auditLog('lab_db_desync', $ruleId, $detail);

        throw new RuntimeException(
            "Firewall e database da riallineare ($ruleId). "
            . ($rolledBack
                ? 'La regola sul firewall è stata ripristinata; aggiorna il database o usa «Riallinea».'
                : 'Rollback automatico del firewall fallito: controlla a mano su NethSecurity e poi riallinea.')
            . ' Dettaglio: ' . $dbEx->getMessage()
        );
    }
}
