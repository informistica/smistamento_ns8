<?php
// ============================================================
//  config.local.php  —  Configurazione locale
//
//  ⚠️  QUESTO FILE NON VA MAI SOVRASCRITTO durante gli aggiornamenti.
//  Contiene solo i parametri che devi personalizzare.
//  Copialo sul server UNA VOLTA SOLA e modificalo.
// ============================================================

// ── Database MySQL ────────────────────────────────────────────
define('DB_HOST', '192.168.8.3');
define('DB_PORT', 20013);
define('DB_NAME', 'ns8_portal');
define('DB_USER', 'ns8portal');
define('DB_PASS', 'epHTI/*mSI[VwMhl');

// ── Sessione ──────────────────────────────────────────────────
define('SESSION_TTL', 28800);      // Durata sessione in secondi (default 8 ore)
