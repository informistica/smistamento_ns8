<?php
require_once __DIR__ . '/../config.php';
startSession();
$u = currentUser();
if ($u) auditLog('logout', $u['username'], 'Logout effettuato', $u);
session_destroy();
header('Location: ../login.php');
exit;
