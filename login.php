<?php
require_once __DIR__ . '/config.php';
startSession();

// Già loggato → vai all'index
if (!empty($_SESSION['user_id'])) { header('Location: index.php'); exit; }

$error = '';
if (isset($_GET['err']) && $_GET['err'] === 'ip') {
    $error = 'Accesso non consentito dalla tua rete. Contatta un amministratore.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($username && $password) {
        try {
            ensureAdminExists();

            // FIX brute-force: controlla tentativi falliti recenti (ultimi 15 min)
            $ipAddr    = clientIp();
            $lockKey   = 'login_fail_' . md5($ipAddr);
            $fails_st  = db()->prepare(
                "SELECT COUNT(*) FROM audit_log
                 WHERE action='login_fail' AND ip=? AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)"
            );
            $fails_st->execute([$ipAddr]);
            $failCount = (int)$fails_st->fetchColumn();

            if ($failCount >= 10) {
                $error = 'Troppi tentativi falliti. Riprova tra qualche minuto.';
            } else {
                $st = db()->prepare("SELECT * FROM users WHERE username = ?");
                $st->execute([$username]);
                $user = $st->fetch();

                // FIX timing attack: esegue password_verify() sempre,
                // anche se l'utente non esiste, con un hash fittizio
                $hashToVerify = $user ? $user['pw_hash'] : '$2y$12$invalidhashusedtoprevtenttimingattacksonusernames00000000';
                $valid = password_verify($password, $hashToVerify) && $user;

                if ($valid) {
                    session_regenerate_id(true);
                    $_SESSION['user_id'] = $user['id'];
                    if (!isIpAllowed()) {
                        session_destroy();
                        $error = 'Accesso non consentito dalla tua rete (' . $ipAddr . ')';
                    } else {
                        auditLog('login', $user['username'], 'Login effettuato', $user);
                        header('Location: index.php');
                        exit;
                    }
                } else {
                    // Registra tentativo fallito nell'audit log
                    auditLog('login_fail', $username, "Tentativo di login fallito per '$username'");
                }
            }
        } catch (Exception $e) {
            $error = 'Errore database: ' . $e->getMessage();
        }
        if (!$error) $error = 'Username o password non corretti';
    } else {
        $error = 'Inserisci username e password';
    }
}

$title = 'NethSecurity 8 Portal';
try { ensureAdminExists(); $title = getSetting('portal_title', $title); } catch (Exception $e) {}
?>
<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= htmlspecialchars($title) ?> — Accesso</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#060c14;color:#e5e7eb;font-family:'Inter',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center}
.card{width:400px;background:#0d1117;border:1px solid #1f2937;border-radius:12px;overflow:hidden;box-shadow:0 25px 60px #000c}
.card-header{background:linear-gradient(135deg,#0a1628,#111827);padding:28px;border-bottom:1px solid #1f2937;text-align:center}
.logo{width:52px;height:52px;border-radius:12px;background:linear-gradient(135deg,#1d4ed8,#3b82f6);display:flex;align-items:center;justify-content:center;font-size:26px;box-shadow:0 0 24px #3b82f688;margin:0 auto 14px}
.card-title{font-size:22px;font-weight:800;color:#f9fafb;letter-spacing:-0.02em}
.card-sub{font-size:11px;color:#3b82f6;letter-spacing:0.1em;margin-top:4px;text-transform:uppercase}
.card-body{padding:28px;display:flex;flex-direction:column;gap:14px}
label{display:flex;flex-direction:column;gap:5px;font-size:11px;font-weight:700;color:#6b7280;letter-spacing:0.06em;text-transform:uppercase}
input{padding:8px 10px;background:#060c14;border:1px solid #1f2937;border-radius:5px;color:#f9fafb;font-size:13px;font-family:'Inter',sans-serif;outline:none;width:100%}
input:focus{border-color:#3b82f6}
.btn{padding:11px;background:#3b82f6;border:none;border-radius:5px;color:#fff;font-weight:700;font-size:13px;cursor:pointer;font-family:'Inter',sans-serif;width:100%;margin-top:4px}
.btn:hover{background:#2563eb}
.error{background:#1c0a0a;border:1px solid #ef444433;border-radius:6px;padding:10px 12px;font-size:12px;color:#fca5a5}
.hint{font-size:10px;color:#374151;border-top:1px solid #1f2937;padding-top:12px;text-align:center;line-height:1.7}
</style>
</head>
<body>
<div class="card">
  <div class="card-header">
    <div class="logo">🔥</div>
    <div class="card-title"><?= htmlspecialchars($title) ?></div>
    <div class="card-sub">Accesso al Portale</div>
  </div>
  <div class="card-body">
    <form method="POST" autocomplete="off">
      <div style="display:flex;flex-direction:column;gap:14px">
        <label>Username
          <input type="text" name="username" value="<?= htmlspecialchars($_POST['username'] ?? '') ?>" autofocus required>
        </label>
        <label>Password
          <input type="password" name="password" required>
        </label>
        <?php if ($error): ?>
          <div class="error">❌ <?= htmlspecialchars($error) ?></div>
        <?php endif ?>
        <button class="btn" type="submit">Accedi al Portale</button>
      </div>
    </form>
    <div class="hint">Credenziali di default: <strong style="color:#4b5563">admin / admin</strong><br>Modificabili nelle Impostazioni dopo l'accesso</div>
  </div>
</div>
</body>
</html>
