<?php
require_once __DIR__ . '/../config.php';
requireAdmin();

$filterUser   = trim($_GET['user']   ?? '');
$filterAction = trim($_GET['action'] ?? '');
$filterDate   = trim($_GET['date']   ?? '');

$where  = ['1=1'];
$params = [];
if ($filterUser)   { $where[] = 'username = ?'; $params[] = $filterUser; }
if ($filterAction) { $where[] = 'action = ?';   $params[] = $filterAction; }
if ($filterDate)   { $where[] = 'DATE(created_at) = ?'; $params[] = $filterDate; }

$st = db()->prepare("SELECT * FROM audit_log WHERE " . implode(' AND ', $where) . " ORDER BY created_at DESC");
$st->execute($params);
$logs = $st->fetchAll();

$filename = 'audit_log_' . date('Ymd_His') . '.csv';
header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="' . $filename . '"');

$out = fopen('php://output', 'w');
// BOM per Excel
fputs($out, "\xEF\xBB\xBF");
fputcsv($out, ['ID','Data/Ora','Utente','Azione','Target','Dettaglio','IP'], ';');
foreach ($logs as $log) {
    fputcsv($out, [
        $log['id'],
        $log['created_at'],
        $log['username'],
        $log['action'],
        $log['target'],
        $log['detail'],
        $log['ip'],
    ], ';');
}
fclose($out);
