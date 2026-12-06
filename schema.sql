-- ============================================================
--  ns8-firewall-portal — Schema MySQL
--  Eseguire una volta: mysql -u root -p < schema.sql
-- ============================================================

CREATE DATABASE IF NOT EXISTS ns8_portal
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE ns8_portal;

CREATE TABLE IF NOT EXISTS users (
  id         VARCHAR(40)  NOT NULL PRIMARY KEY,
  username   VARCHAR(64)  NOT NULL UNIQUE,
  pw_hash    VARCHAR(255) NOT NULL,
  full_name  VARCHAR(128) NOT NULL DEFAULT '',
  email      VARCHAR(128) NOT NULL DEFAULT '',
  role       ENUM('superadmin','operator','viewer') NOT NULL DEFAULT 'viewer',
  avatar     VARCHAR(4)   NOT NULL DEFAULT '??',
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS permissions (
  user_id    VARCHAR(40)  NOT NULL,
  rule_id    VARCHAR(128) NOT NULL,
  can_view   TINYINT(1)   NOT NULL DEFAULT 0,
  can_edit   TINYINT(1)   NOT NULL DEFAULT 0,
  can_toggle TINYINT(1)   NOT NULL DEFAULT 0,
  can_delete TINYINT(1)   NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, rule_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS settings (
  k VARCHAR(64) NOT NULL PRIMARY KEY,
  v TEXT        NOT NULL
) ENGINE=InnoDB;

INSERT IGNORE INTO settings (k, v) VALUES
  ('portal_title',     'NethSecurity 8 Portal'),
  ('auto_refresh',     '0'),
  ('refresh_interval', '60'),
  ('fw_host',          ''),
  ('fw_api_username',  'root'),
  ('fw_token_enc',     ''),
  ('fw_creds_enc',     ''),
  ('allowed_networks',  ''), -- CIDR separati da virgola, vuoto = nessuna restrizione
  ('check_xff',         '1'), -- 1 = considera X-Forwarded-For (solo se REMOTE_ADDR è in trusted_proxies)
  ('trusted_proxies',   ''); -- IP/CIDR dei reverse proxy fidati; vuoto = ignora X-Forwarded-For

INSERT IGNORE INTO settings (k, v) VALUES ('trusted_proxies', '');

-- ── Log azioni utenti ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
  id         INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id    VARCHAR(40)  NOT NULL DEFAULT '',
  username   VARCHAR(64)  NOT NULL DEFAULT '',
  action     VARCHAR(64)  NOT NULL COMMENT 'login, logout, rule_toggle, rule_delete, user_save, user_delete, perms_save, settings_save, pc_block, lab_migrate',
  target     VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'ID regola, username utente, ecc.',
  detail     TEXT         NOT NULL COMMENT 'Descrizione leggibile',
  ip         VARCHAR(64)  NOT NULL DEFAULT '',
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_audit_user (user_id),
  INDEX idx_audit_created (created_at)
) ENGINE=InnoDB;

-- ── Laboratori (controllo MAC per PC) ─────────────────────────
-- Creare a mano sul server: il portale non esegue CREATE TABLE.
-- Popolamento iniziale: pulsante «Registra laboratori» (prefisso Drop-Lab).
CREATE TABLE IF NOT EXISTS labs (
  rule_id             VARCHAR(128)  NOT NULL PRIMARY KEY,
  hostset_id          VARCHAR(128)  NOT NULL DEFAULT '',
  name                VARCHAR(128)  NOT NULL DEFAULT '',
  original_rule_json  MEDIUMTEXT    NULL,
  migrated            TINYINT(1)    NOT NULL DEFAULT 0,
  created_at          TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
