# ns8-firewall-portal — Deploy Guide (PHP puro + MySQL)

Portale per gestire le regole firewall di **NethSecurity 8**, con controllo granulare dei PC di laboratorio tramite lista MAC.

## File del progetto

```
/var/www/ns8-firewall-portal/
  ├── config.local.php    ← credenziali DB e parametri locali  ⚠️ non in git
  ├── config.php          ← funzioni condivise (DB, sessione, API firewall)
  ├── schema.sql          ← schema MySQL (users, permissions, settings, audit_log, labs)
  ├── login.php           ← accesso al portale
  ├── index.php           ← tabella regole firewall
  ├── lab.php             ← pagina laboratorio (blocco/sblocco per PC)
  ├── users.php           ← gestione utenti e permessi  (solo admin)
  ├── settings.php        ← impostazioni portale e connessione firewall
  ├── audit.php           ← log azioni  (solo admin)
  ├── style.php           ← CSS condiviso (incluso via PHP)
  ├── nav.php             ← barra navigazione condivisa
  └── actions/
      ├── logout.php
      ├── fw_connect.php      ← login API firewall; token e credenziali cifrate in settings
      ├── fw_disconnect.php   ← solo superadmin, POST + CSRF
      ├── fw_refresh.php
      ├── rule_toggle.php     ← abilita/disabilita regola generica
      ├── rule_delete.php
      ├── lab_pc.php          ← registra / migra / blocca-sblocca PC laboratorio
      ├── settings_save.php
      ├── ip_restriction_save.php
      ├── change_password.php
      ├── user_save.php
      ├── user_delete.php
      ├── perms_save.php
      └── audit_export.php
```

---

## Requisiti

- PHP >= 8.1 con estensioni: `pdo`, `pdo_mysql`, `curl`, `json`, `openssl`
- MySQL >= 8.0 o MariaDB >= 10.6
- Apache con `mod_rewrite` oppure Nginx + PHP-FPM
- NethSecurity 8.x con API `ns.firewall`, `ns.objects`, `ns.dhcp` (verificato su 8.8.1)

---

## 1. Database MySQL

```sql
CREATE USER 'ns8portal'@'localhost' IDENTIFIED BY 'CAMBIA_QUESTA_PASSWORD';
CREATE DATABASE ns8_portal CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
GRANT ALL PRIVILEGES ON ns8_portal.* TO 'ns8portal'@'localhost';
FLUSH PRIVILEGES;
```

Poi crea le tabelle:

```bash
mysql -u root -p ns8_portal < schema.sql
```

Su un database già esistente, applica almeno la tabella `labs` da `schema.sql`.
Il portale **non** esegue `CREATE TABLE` a runtime (l'utente MySQL può non avere il permesso `CREATE`).

---

## 2. Installazione

```bash
mkdir -p /var/www/ns8-firewall-portal/actions
cp *.php *.sql /var/www/ns8-firewall-portal/
cp actions/*.php /var/www/ns8-firewall-portal/actions/

# Credenziali DB in config.local.php (non sovrascrivere negli aggiornamenti)
cp config.local.php.example config.local.php   # se presente
nano /var/www/ns8-firewall-portal/config.local.php
```

---

## 3a. Apache

```apache
<VirtualHost *:443>
    ServerName tuoserver.esempio.it
    DocumentRoot /var/www/ns8-firewall-portal

    <Directory /var/www/ns8-firewall-portal>
        Options -Indexes
        AllowOverride All
        Require all granted
    </Directory>

    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs/tuoserver.crt
    SSLCertificateKeyFile /etc/ssl/private/tuoserver.key
</VirtualHost>
```

`.htaccess` nella root (opzionale):
```apache
DirectoryIndex login.php
```

---

## 3b. Nginx

```nginx
server {
    listen 443 ssl;
    server_name tuoserver.esempio.it;
    root /var/www/ns8-firewall-portal;
    index login.php;

    ssl_certificate     /etc/ssl/certs/tuoserver.crt;
    ssl_certificate_key /etc/ssl/private/tuoserver.key;

    location / {
        try_files $uri $uri/ /login.php;
    }

    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.1-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
    }

    location ~ ^/(style|nav)\.php$ { deny all; }
}
```

---

## 4. Primo accesso

Vai su `https://tuoserver/login.php`

1. Cambia la password: **Impostazioni → Cambia Password**
2. Configura il firewall: **Impostazioni → Connessione Firewall**
3. Crea gli utenti: **Utenti & Permessi → Nuovo Utente**
4. Assegna i permessi sulle regole: **🔑 Permessi**

### Laboratori (controllo MAC)

1. Applica la tabella `labs` da `schema.sql` se non l'hai già fatto
2. Come Super Admin, in **Regole** usa **Registra laboratori** (trova le forward con prefisso `Drop-Lab`)
3. Apri un laboratorio dal nome (badge LAB)
4. **Passa al controllo MAC** (una volta per laboratorio): la regola resta disattivata e usa una lista MAC
5. Da quel momento: **Blocca tutti**, **Sblocca tutti**, selettore per ogni PC

Il permesso `can_toggle` sulla regola del laboratorio vale per tutta la pagina e per i singoli PC.

---

## Note importanti

| Cosa | Dove |
|---|---|
| Sessioni portale | PHP session (cookie `ns8portal`) |
| Token firewall | `settings.fw_token_enc` — JWT cifrato AES-256-CBC + HMAC, persistente |
| Credenziali API firewall | `settings.fw_creds_enc` — cifrate, usate per il rinnovo automatico del token |
| Credenziali DB | `config.local.php` — **non** in git (vedi `.gitignore`) |
| Password utenti | `password_hash()` bcrypt cost 12 su MySQL |
| Chiamate al firewall | lato server via cURL — nessun problema CORS o self-signed |
| CSRF | token in sessione verificato su ogni form POST |
| Laboratori | tabella `labs`; PC risolti in sola lettura da host set + lease DHCP statici |
| MAC segnaposto | `02:00:00:00:00:00` — usato quando nessun PC è bloccato, nascosto in pagina |

La connessione al firewall avviene **lato server PHP tramite cURL**, quindi:
- il certificato self-signed di NethSecurity non causa problemi nel browser
- le credenziali API non transitano nel browser dopo il form di connessione

### Reverse proxy e IP client (`check_xff` + `trusted_proxies`)

`clientIp()` usa sempre `REMOTE_ADDR` come base. L'header `X-Forwarded-For` viene considerato **solo** se:

1. in Impostazioni è attivo **Considera X-Forwarded-For** (`check_xff=1`)
2. è compilato **Proxy fidati** (`trusted_proxies`, IP o CIDR; un IP singolo vale come `/32`)
3. `REMOTE_ADDR` appartiene a un proxy in quella lista

In quel caso la catena XFF viene letta da destra a sinistra, saltando i proxy fidati, e si prende il primo IP client valido. Se `trusted_proxies` è vuoto, l'header viene ignorato (anche con `check_xff=1`).

Dietro il reverse proxy di NethServer:

1. Imposta `check_xff=1` e `trusted_proxies` con l'IP del proxy (es. l'indirizzo con cui NethServer parla al portale)
2. Sul nginx del portale conviene accettare solo quel proxy, ad esempio:

```nginx
allow <ip_del_proxy>;
deny all;
```

Così un client non può spezzare direttamente al PHP né spoofare `X-Forwarded-For` senza passare dal proxy fidato.

### Sicurezza regole laboratorio

Una regola forward `lan→wan` senza `ns_src`, senza `src_ip` e senza `src_mac` corrisponderebbe a tutta la LAN.
Per questo una regola migrata non viene mai salvata con lista MAC vuota: quando nessun PC è bloccato contiene solo il MAC segnaposto e resta disattivata.
Il portale rifiuta di abilitare una regola senza sorgente reale.

Le regole presenti in `labs` non si possono eliminare né abilitare/disabilitare da `rule_delete.php` / `rule_toggle.php`: solo da `lab.php` / `actions/lab_pc.php`.

Prima di ogni modifica laboratorio il portale controlla le modifiche UCI in sospeso (`uci changes`).
Se ce ne sono (es. lasciate dall'interfaccia di NethSecurity), si ferma e chiede di applicarle o scartarle lì.
Se `edit-rule` o il commit falliscono, esegue `uci revert` su `firewall` per non lasciare modifiche in sospeso.

Se il firewall viene aggiornato ma l'`UPDATE` su `labs` fallisce, il portale tenta di ripristinare la regola allo stato precedente e segnala **firewall e database da riallineare** con l'id della regola.

### Riallineamento firewall ↔ database

A ogni apertura di `lab.php` il portale confronta lo stato della regola sul firewall (`src_mac`, `enabled`, segnaposto, presenza di `ns_src`) con il flag `migrated` in `labs`.

Se non coincidono compare l'avviso **firewall e database da riallineare** con l'id della regola.

Solo il Super Admin può usare **Riallinea DB ← firewall**:

1. Verifica che lo stato sul firewall sia valido (non una regola senza sorgente / aperta a tutta la LAN)
2. Se non è valido: **non** riallinea — controlla e correggi a mano su NethSecurity
3. Se è valido: aggiorna solo la tabella `labs` (incluso `migrated` e `hostset_id`) perché rispecchi il firewall
4. **Non scrive mai** sul firewall
5. L'operazione è registrata nell'audit con lo stato prima e dopo

Procedura tipica dopo un intervento manuale su NethSecurity o un errore DB:

1. Apri il laboratorio incriminato
2. Se l'avviso parla di stato non valido, sistema la regola su NethSecurity (host set oppure lista MAC con segnaposto, mai senza sorgente)
3. Ricarica `lab.php` e, se l'avviso resta ma lo stato è valido, premi **Riallinea DB ← firewall**
4. Controlla l'audit log
