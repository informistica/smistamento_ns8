<?php
// Forza il ricaricamento delle regole semplicemente tornando all'index
// (le regole vengono caricate live ad ogni caricamento della pagina)
require_once __DIR__ . '/../config.php';
requireLogin();
header('Location: ../index.php');
exit;
