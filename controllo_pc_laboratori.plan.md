---
name: Controllo PC laboratori
overview: Il portale guadagna una pagina per laboratorio che blocca i singoli PC scrivendo src_mac sulla regola forward esistente. Gli host set e i lease DHCP restano in sola lettura; nessuna regola viene abilitata durante lo sviluppo.
todos:
  - id: fix-disconnect
    content: Riservare fw_disconnect.php al superadmin, solo POST, con CSRF; aggiornare il form in settings.php
    status: completed
  - id: schema-helpers
    content: schema.sql per labs (niente CREATE dal PHP), payload edit-rule, MAC segnaposto, guardia, GET_LOCK, controllo e annullamento UCI
    status: completed
  - id: lab-page
    content: "lab.php e actions/lab_pc.php: registrazione, migrazione, ripristino spento, blocca/sblocca, audit"
    status: completed
  - id: index-readme
    content: Link da index.php solo per le righe in labs e aggiornamento del README
    status: completed
isProject: false
---

# Controllo MAC dei PC di laboratorio

Nessuna modifica a NethSecurity. Il portale usa le API già presenti su 8.8.1. Durante lo sviluppo non si chiama il firewall reale: registrazione, migrazione e blocchi partono solo dai pulsanti, e il collaudo lo fa Mauro su un laboratorio.

## API verificata

Sorgente: [`packages/ns-api/files/ns.firewall`](https://github.com/NethServer/nethsecurity/blob/main/packages/ns-api/files/ns.firewall), [`packages/python3-nethsec/src/nethsec/firewall/__init__.py`](https://github.com/NethServer/nethsecurity/blob/main/packages/python3-nethsec/src/nethsec/firewall/__init__.py) e [`packages/ns-api/files/ns.commit`](https://github.com/NethServer/nethsecurity/blob/main/packages/ns-api/files/ns.commit) su `main`. L'elenco e l'annullamento UCI sono in [rpcd `uci.c`](https://github.com/openwrt/rpcd/blob/master/uci.c).

`edit-rule` richiede sempre: `id`, `name`, `src`, `src_ip`, `dest`, `dest_ip`, `proto`, `dest_port`, `target`, `ns_service`, `enabled`, `log`, `ns_tag`. Facoltativi, letti con `.get`: `ns_src`, `ns_dst`, `ns_link`, `src_mac` (default `[]`).

- `src_ip` e `dest_ip` in scrittura sono liste di stringhe. `list-forward-rules` li restituisce arricchiti come `{value, label, type}`: vanno appiattiti su `value`, altrimenti la validazione risponde `invalid_format`.
- `ns_src` assente o vuoto viene cancellato (`if ns_src` in `setup_rule`). Va omesso insieme a `src_ip: []`, altrimenti `src_mac` produce `error.src_mac_conflict`.
- `src_mac` è una lista di MAC minuscoli `aa:bb:cc:dd:ee:ff`. Lista vuota o assente cancella l'opzione. Una forward `lan→wan` senza `ns_src`, senza `src_ip` e senza `src_mac` corrisponde a tutta la LAN.
- `ns_service` `*` (protocollo all, il caso dei laboratori) ignora `dest_port` e forza `proto=all`. Se `ns_service` è `custom`, `dest_port` deve essere una lista di stringhe: `" ".join` spacchetta una stringa carattere per carattere.
- `list-forward-rules` tiene i campi UCI non arricchiti, quindi `ns_src` (`objects/ns_...`) c'è nella risposta.
- `ns.dhcp list-static-leases` identifica il lease nel campo `lease`; MAC in `macaddr`, IP in `ipaddr`, nome in `hostname`. Il riferimento nell'host set è `dhcp/{lease}`.
- `ns.objects list-hosts` è sola lettura: l'host set ha `ipaddr` con quei riferimenti. Nessuna scrittura su `ns.objects`.
- `ns.commit` ha solo il metodo `commit`. Itera le chiavi di `changes` e fa `uci commit` di quel database: con `['firewall']` applica tutte le modifiche firewall già in sospeso, anche quelle lasciate dall'interfaccia web, non solo la regola appena toccata. Non sa elencarle né annullarle.
- L'oggetto ubus `uci` sì. `uci changes` con `{"config":"firewall"}` restituisce `changes`, lista di tuple `["set", sezione, opzione, valore]`. `uci revert` con `{"config":"firewall"}` scarta tutte le modifiche non committate di quel database. Il portale le chiama con `nethUbus` sullo stesso `/api/ubus/call`. Se l'ACL del token le rifiuta, l'azione si ferma e non si commette alla cieca.

## Correzioni preliminari

[actions/fw_disconnect.php](actions/fw_disconnect.php) oggi cancella token e credenziali per qualunque utente loggato, via GET, senza CSRF. Diventa `requireAdmin()`, solo POST, con lo stesso `hash_equals` già usato in [actions/rule_toggle.php](actions/rule_toggle.php). In [settings.php](settings.php) il link "Disconnetti" diventa un form POST.

[README.md](README.md) va allineato al codice: token in `settings.fw_token_enc`, credenziali in `fw_creds_enc`, non in sessione; pagina laboratorio, tabella `labs` da creare a mano con [schema.sql](schema.sql), e il MAC segnaposto.

## Dati

Solo [schema.sql](schema.sql). Il PHP non esegue `CREATE TABLE`: l'utente MySQL su 192.168.8.3 può non avere il permesso `CREATE`. La tabella la crei tu quando porti il codice sul server. Se manca, la pagina laboratorio mostra l'errore e chiede di applicare `schema.sql`.

- `labs`: `rule_id` PK, `hostset_id`, `name`, `original_rule_json`, `migrated`.

`migrated` distingue una regola già passata ai MAC da una di cui si conserva solo lo snapshot.

Il prefisso `Drop-Lab` serve solo al primo popolamento. Un pulsante superadmin "Registra laboratori" inserisce le forward con quel prefisso che non sono ancora in tabella (`rule_id`, nome, `hostset_id` letto da `ns_src`). Da quel momento un laboratorio è solo una riga di `labs`: il prefisso non decide più i link. L'appartenenza dei PC resta l'host set (`hostset_id`), letto e mai modificato.

## MAC segnaposto

Costante `02:00:00:00:00:00`, MAC locale inesistente. Una regola migrata non viene mai salvata con `src_mac` vuota, nemmeno da spenta: l'interfaccia di NethSecurity può accenderla e la guardia del portale lì non arriva.

- Insieme bloccato vuoto (migrazione, sblocco dell'ultimo PC, "Sblocca tutti"): `src_mac` = solo il segnaposto e `enabled: false`, in un unico `edit-rule`.
- Blocco di un PC a regola spenta: `src_mac` = solo il MAC di quel PC, senza segnaposto, poi abilitata.
- "Blocca tutti": tutti i MAC reali del laboratorio, senza segnaposto, poi abilitata.
- Sblocco di un PC con altri ancora bloccati: si toglie quel MAC e la regola resta accesa.
- In pagina il segnaposto non si mostra. Regola spenta, o lista ridotta al solo segnaposto: nessun PC risulta bloccato.

## Guardia, modifiche in sospeso, errore a metà

In [config.php](config.php):

- `buildFirewallEditPayload($rule, $changes)` ricostruisce il JSON di scrittura. Copia i campi letti, appiattisce gli IP, normalizza i MAC in minuscolo. Non rimanda `index` né `system_rule`. Su una regola migrata sostituisce la lista vuota con il segnaposto.
- `assertRuleNotWideOpen($payload)` rifiuta l'abilitazione se non c'è `ns_src`, non c'è `src_ip`, e `src_mac` è vuota oppure contiene solo il segnaposto. È l'unico punto che autorizza `enable-rule` e `edit-rule` delle regole laboratorio. Le altre regole, che hanno `ns_src` o `src_ip`, continuano a funzionare.

Lock: `GET_LOCK` MySQL sulla connessione PDO di `db()`, nome legato a `rule_id`, timeout 15 secondi, `RELEASE_LOCK` in `finally`. Dentro il lock si rilegge la regola.

Sequenza di scrittura, al posto di `nethCommit()` che oggi ingoia l'errore:

1. `uci changes` su `firewall`. Se `changes` non è vuoto, stop senza scrivere e senza `uci revert`: quelle modifiche sono di qualcun altro. Il messaggio dice di aprirle nell'interfaccia di NethSecurity e di applicarle oppure scartarle lì, poi di riprovare dal portale. Esempio: "Sul firewall ci sono modifiche non ancora applicate. Aprilo, applicale o scartale, poi riprova."
2. `edit-rule`. Se risponde errore, `uci revert` su `firewall` comunque: la chiamata può avere già messo in staging una parte della regola. Il passo 1 ha trovato lo staging vuoto, quindi il revert toglie solo quel tentativo.
3. `ns.commit` solo di `firewall`.
4. Se il commit fallisce, di nuovo `uci revert` su `firewall`, per lo stesso motivo. L'utente vede l'errore; la modifica non resta in sospeso per il commit successivo.

`nethCommit()` delle azioni già esistenti (toggle ed elimina regola) non cambia comportamento in questo lavoro.

## Pagine e azioni

```mermaid
flowchart LR
  index[index.php] --> lab[lab.php]
  lab --> act[actions/lab_pc.php]
  act --> lock[GET_LOCK]
  lock --> pending[uci changes]
  pending --> edit[edit-rule]
  edit -->|fallisce| revert[uci revert firewall]
  edit --> commit["ns.commit firewall"]
  commit -->|fallisce| revert
```

- [index.php](index.php): il link a `lab.php?rule=` c'è solo se `rule_id` è in `labs`. Il toggle generico di quella riga sparisce. Finché esistono forward `Drop-Lab` non ancora registrate, il superadmin vede il pulsante di registrazione.
- `lab.php`: elenco PC (nome, IP, MAC, selettore). In alto "Blocca tutti" e "Sblocca tutti". Lo stato arriva sempre dal firewall. Senza migrazione i selettori sono disabilitati e il superadmin vede "Passa al controllo MAC" e, se già migrato, "Ripristina regola originale".
- `actions/lab_pc.php`: un POST con `op` (`register`, `block`, `unblock`, `block_all`, `unblock_all`, `migrate`, `restore`). CSRF e `can_toggle` su ogni POST, non solo all'apertura. Registrazione, migrazione e ripristino solo `superadmin`.
  - Registrazione: `INSERT` delle `Drop-Lab` mancanti. Non migra e non tocca il firewall.
  - Migrazione: salva il JSON originale, `edit-rule` con `ns_src` vuoto, `src_ip: []`, `src_mac: ["02:00:00:00:00:00"]`, `enabled: false`.
  - Ripristino: rimanda il JSON originale forzando `enabled: false`, qualunque fosse lo stato salvato, e rimette `migrated` a 0. Il laboratorio non si riaccende di colpo.
  - Blocco singolo e "Blocca tutti" passano dalla guardia e abilitano solo con almeno un MAC reale.
  - Sblocco dell'ultimo MAC e "Sblocca tutti" salvano il segnaposto e lasciano la regola spenta.
- Audit tramite `auditLog`: utente, laboratorio, nome PC, MAC e azione (`pc_block`, `pc_unblock`, `lab_block_all`, `lab_unblock_all`, `lab_migrate`, `lab_restore`). Nel dettaglio di "sblocca tutti" non si elenca il segnaposto come PC.

Chi ha `can_view` apre la pagina; i comandi richiedono `can_toggle`. Il superadmin passa sempre.

`config.local.php` non si tocca. Nessuno script di prova abilita una regola.
