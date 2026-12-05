# Portale ns8-firewall-portal — Controllo granulare dei PC di laboratorio

**Documento per il tecnico**  
Data: 5 dicembre 2026 (Europe/Rome)  
Repository: `smistamento_ns8` (branch `main`, allineato a `origin/main`)  
Commit di riferimento:
- `b9cc004` (4 dicembre 2026, 22:07 Europe/Rome) — controllo granulare per PC
- `bfd9c8f` (4 dicembre 2026, 22:10 Europe/Rome) — piano di implementazione nel repo
- `b7b5ac3` (5 dicembre 2026, 08:35 Europe/Rome) — hardening: delete/toggle bloccati sulle regole in `labs`, rollback se l'UPDATE del database fallisce, avviso di disallineamento e azione «Riallinea»

Stato del codice: **implementato e pushato su GitHub**. Al momento della stesura non risulta ancora portato sul server di produzione: va dispiegato e collaudato su un solo laboratorio prima dell'uso ordinario.

Questo documento rendiconta le modifiche al portale e le accortezze adottate per evitare che un errore di scrittura sulle regole firewall possa bloccare **tutta la LAN**. Non contiene password, token o credenziali.

---

## 1. Scopo

Il portale gestisce le regole firewall di NethSecurity 8. Finora il blocco di un laboratorio era «tutto o niente»: una regola `DROP` `lan → wan` applicata all'intero host set del laboratorio.

Si è aggiunto un **controllo per singolo PC**, con una pagina dedicata per ogni laboratorio (`lab.php`). Da quella pagina un operatore autorizzato può bloccare o sbloccare un PC, tutti i PC, oppure ripristinare la regola originale (sempre disattivata).

Non si creano nuove regole firewall e non si modificano gli host set né i lease DHCP. Si riusa la regola `Drop-Lab*` già esistente, cambiando solo il criterio di origine: dall'host set a una lista di indirizzi MAC (`src_mac`).

---

## 2. Contesto e stato iniziale del firewall

Verifiche **in sola lettura** su NethSecurity **8.8.1**, API `https://192.168.8.1:9090`. Durante i controlli **non è stata fatta alcuna modifica** al firewall (nessun add, edit, enable, disable o commit).

Regole laboratorio già presenti (forward, id 22–29), **tutte disabilitate** al momento della verifica:

| Nome regola           | Direzione | Azione | Origine                         |
|-----------------------|-----------|--------|---------------------------------|
| Drop-LabInfo1         | lan → wan | DROP   | host set (`ns_src`) di lease DHCP |
| Drop-LabInfo2         | lan → wan | DROP   | idem                            |
| Drop-LabInfo3         | lan → wan | DROP   | idem                            |
| Drop-LabInfo4         | lan → wan | DROP   | idem                            |
| Drop-LabInfo5         | lan → wan | DROP   | idem                            |
| Drop-LabElettronica   | lan → wan | DROP   | idem                            |
| Drop-LabTPSEE         | lan → wan | DROP   | idem                            |
| Drop-LabLinguistico   | lan → wan | DROP   | idem                            |

Punti confermati, importanti per capire il rischio:

- **Oggi il blocco è basato sull'IP, non sul MAC.** `ns_src` punta a un host set i cui membri sono riferimenti `dhcp/<lease>`. I MAC entrano in gioco solo perché i 209 lease DHCP statici associano MAC e IP (`ns_binding=0`). Fino alla migrazione al controllo MAC, abilitare una di queste regole blocca tutti i PC dell'host set (comportamento storico).
- **`src_mac` è incompatibile con `ns_src` / `src_ip`.** Non si possono usare insieme: l'API risponde `error.src_mac_conflict`.
- **Il rischio principale:** una regola forward `lan → wan` `DROP` **senza** `ns_src`, **senza** `src_ip` e **senza** `src_mac` (lista vuota o assente) corrisponde a **tutta la LAN**. Un `src_mac` vuoto, in particolare, è la condizione da evitare in ogni scrittura.
- Una modifica agli host set (`ns.objects`) provoca un `fw4 restart`. Per questo gli host set restano in **sola lettura**: il portale non li scrive. Il controllo per PC si fa solo con `src_mac` sulla regola esistente.
- `ns.commit` applica **tutte** le modifiche firewall già in sospeso, anche quelle lasciate dall'interfaccia web, non solo l'ultima regola toccata dal portale. Prima di scrivere, quindi, il portale controlla `uci changes` e si ferma se lo staging non è vuoto.

Il database degli oggetti del portale (host 192.168.8.3) e il firewall non sono stati alterati in fase di analisi.

---

## 3. Cosa è cambiato nel portale

### 3.1 File toccati o aggiunti

| File | Ruolo |
|------|--------|
| `schema.sql` | Aggiunta la tabella `labs` (da creare a mano sul database; il PHP **non** esegue `CREATE TABLE`) |
| `config.php` | Costante MAC segnaposto, costruzione del payload `edit-rule`, guardia anti-LAN, lock MySQL, `uci changes` / `uci revert`, commit che non ignora l'errore, confronto stato firewall/database, rollback se l'UPDATE su `labs` fallisce |
| `lab.php` | **Nuova** pagina: elenco PC del laboratorio, selettori, Blocca tutti / Sblocca tutti, migrazione e ripristino; a ogni apertura confronta firewall e `labs` e, se divergono, mostra l'avviso di riallineamento |
| `actions/lab_pc.php` | Azioni: `register`, `migrate`, `restore`, `block`, `unblock`, `block_all`, `unblock_all`, `realign` (solo Super Admin, aggiorna unicamente la tabella `labs`) |
| `index.php` | Link alla pagina laboratorio solo per le regole registrate in `labs`; scompaiono il toggle generico e il pulsante Elimina su quelle righe; pulsante «Registra laboratori» per il Super Admin |
| `actions/rule_toggle.php` | Rifiuta il toggle di **qualsiasi** regola presente in `labs` (migrata o no); il tentativo è scritto nell'audit |
| `actions/rule_delete.php` | Rifiuta l'eliminazione di **qualsiasi** regola presente in `labs`; il tentativo è scritto nell'audit |
| `actions/fw_disconnect.php` | Riservato al Super Admin, solo POST, con controllo CSRF |
| `settings.php` | Il pulsante «Disconnetti» è un form POST con token CSRF |
| `README.md` | Allineato al comportamento reale (laboratori, tabella `labs`, MAC segnaposto, sequenza UCI, riallineamento) |
| `controllo_pc_laboratori.plan.md` | Piano di implementazione conservato nel repository |

`config.local.php` **non è stato modificato** e non va toccato in questo lavoro (contiene le credenziali). Non ci sono script di prova che abilitano una regola.

### 3.2 Tabella `labs`

Campi: `rule_id` (chiave, id della regola forward), `hostset_id`, `name`, `original_rule_json` (snapshot della regola prima della migrazione), `migrated` (0/1).

Il prefisso `Drop-Lab` serve **solo** al primo popolamento. Il pulsante Super Admin «Registra laboratori» inserisce le forward con quel prefisso non ancora in tabella. Da quel momento un laboratorio è una riga di `labs`: il prefisso non decide più i link. L'elenco dei PC continua a essere letto dall'host set (`hostset_id`), **senza mai modificarlo**.

La registrazione non migra e non tocca il firewall.

### 3.3 Pagine e permessi

- Chi ha `can_view` sulla regola apre `lab.php`.
- I comandi di blocco/sblocco richiedono `can_toggle`.
- Registrazione, migrazione, ripristino e **riallineamento** sono riservati al **Super Admin**.
- Lo stato visualizzato arriva sempre dal firewall, non da una cache locale. Il MAC segnaposto non viene mostrato in pagina. Regola spenta, oppure lista ridotta al solo segnaposto: nessun PC risulta bloccato.
- Prima della migrazione i selettori sono disabilitati.
- A ogni apertura di `lab.php` il portale confronta lo stato della regola sul firewall (modalità MAC o host set, presenza del segnaposto, `src_mac`, `enabled`, `ns_src`) con il flag `migrated` e l'`hostset_id` in `labs`. Se non coincidono, oppure se lo stato sul firewall non è valido, compare l'avviso **firewall e database da riallineare** con l'id della regola.

Flusso operativo previsto:

1. Applicare la tabella `labs` da `schema.sql`.
2. Super Admin: «Registra laboratori».
3. Aprire **un** laboratorio e «Passa al controllo MAC»: la regola resta **disattivata**, con solo il MAC segnaposto.
4. Da quel momento: blocco/sblocco per PC, «Blocca tutti», «Sblocca tutti».
5. In emergenza o per tornare indietro: «Ripristina regola originale» (la regola viene riscritta dallo snapshot e lasciata **spenta**).

---

## 4. Accortezze per non bloccare tutta la LAN

Queste protezioni sono **presenti nel codice** del repository, in linea con il piano approvato (piano v2 e due integrazioni della revisione: `uci revert` anche se fallisce `edit-rule`, e messaggio esplicito sulle modifiche in sospeso). Il commit `b7b5ac3` ha inoltre chiuso tre punti deboli emersi in revisione (delete/toggle delle regole laboratorio, disallineamento dopo un UPDATE fallito, procedura di riallineamento).

### 4.1 MAC segnaposto `02:00:00:00:00:00`

È un MAC locale (bit U/L), inesistente sulla rete. Una regola migrata **non viene mai salvata con `src_mac` vuota**, nemmeno da spenta.

Perché serve anche a regola spenta: l'interfaccia di NethSecurity può riaccendere la regola, e in quel caso la guardia del portale non interviene. Se `src_mac` fosse vuoto, l'accensione dalla UI bloccherebbe tutta la LAN. Con il solo segnaposto, la regola accesa non corrisponde a nessun host reale.

Comportamento:

- Insieme bloccato vuoto (migrazione, sblocco dell'ultimo PC, «Sblocca tutti»): `src_mac` = solo il segnaposto e `enabled: false`, in un unico `edit-rule`.
- Blocco di un PC a regola spenta: `src_mac` = solo il MAC di quel PC (senza segnaposto), poi regola abilitata. Non si riaccende una lista precedente.
- «Blocca tutti»: tutti i MAC reali del laboratorio, senza segnaposto, regola abilitata.
- Sblocco di un PC con altri ancora bloccati: si toglie quel MAC e la regola resta accesa.

**Attenzione in UI NethSecurity:** non cancellare il MAC segnaposto e non salvare una regola `Drop-Lab*` senza un'origine (`ns_src` oppure almeno un MAC reale o il segnaposto).

### 4.2 Guardia `assertRuleNotWideOpen`

Prima di ogni scrittura di una regola laboratorio il portale rifiuta l'**abilitazione** se non c'è `ns_src`, non c'è `src_ip`, e `src_mac` è vuota oppure contiene solo il segnaposto. Messaggio: l'operazione è rifiutata perché una regola attiva senza sorgente reale bloccherebbe tutta la LAN.

È il punto unico che autorizza le `edit-rule` dei laboratori.

### 4.3 Lock per regola (`GET_LOCK`)

Ogni operazione su un laboratorio prende un lock MySQL sul `rule_id` (timeout 15 secondi) e, dentro il lock, rilegge la regola dal firewall. Così due operatori non possono scrivere la stessa regola in parallelo. Il lock viene rilasciato sempre (`RELEASE_LOCK` in `finally`).

### 4.4 Sequenza di scrittura (il punto più delicato)

`ns.commit` applica **tutte** le pending del database `firewall`. Per questo la sequenza **non** usa la vecchia `nethCommit()` (che ingoiava l'errore; quella resta invariata solo per toggle/elimina delle regole non-laboratorio, come previsto dal piano).

Per i laboratori si usa `applyLabRuleEdit`:

1. **`uci changes` su `firewall`.** Se lo staging non è vuoto, **stop senza scrivere e senza `uci revert`**: quelle modifiche sono di qualcun altro (tipicamente l'interfaccia di NethSecurity). Il messaggio è esplicito: *«Sul firewall ci sono modifiche non ancora applicate. Apri l'interfaccia di NethSecurity, applicale oppure scartale, poi riprova dal portale.»* Se la chiamata `uci changes` fallisce (per esempio ACL del token insufficiente), l'operazione è annullata: **non si commette alla cieca**.
2. **`edit-rule`.** Se risponde errore, si esegue comunque **`uci revert` su `firewall`**: la chiamata può avere già messo in staging una parte della regola. Il passo 1 ha trovato lo staging vuoto, quindi il revert toglie solo quel tentativo.
3. **`ns.commit` solo di `firewall`**, con una funzione che **non ignora** l'errore (`nethCommitOrFail`).
4. Se il commit fallisce, di nuovo **`uci revert` su `firewall`**. L'utente vede l'errore; la modifica non resta in sospeso per il commit successivo.

### 4.5 Snapshot e ripristino

Prima della migrazione il JSON originale della regola è salvato in `labs.original_rule_json`. «Ripristina regola originale» rinvia quello snapshot, **forzando `enabled: false`** qualunque fosse lo stato salvato, e rimette `migrated` a 0. Il laboratorio non si riaccende di colpo. Se lo snapshot contiene `ns_src`, si ripristina l'host set e si svuota `src_mac` (evita il conflitto `src_mac` / `ns_src`).

### 4.6 Altre protezioni di processo

- La tabella `labs` si crea **solo** da `schema.sql`, non a runtime (l'utente MySQL può non avere il permesso `CREATE`). Se manca, le pagine lo segnalano e non procedono.
- Registrazione laboratori: solo Super Admin; salta le regole `Drop-Lab*` senza `ns_src`.
- `fw_disconnect.php` (cancella token e credenziali API): solo Super Admin, solo POST, con CSRF.
- Ogni azione laboratorio è tracciata in `audit_log` (`lab_register`, `lab_migrate`, `lab_restore`, `pc_block`, `pc_unblock`, `lab_block_all`, `lab_unblock_all`), con utente, laboratorio, nome PC e MAC dove applicabile. In «sblocca tutti» il segnaposto non è elencato come PC.
- Il link a `lab.php` compare in `index.php` **solo** per le regole presenti in `labs`.
- Host set e lease DHCP: solo lettura (`ns.objects list-hosts`, `ns.dhcp list-static-leases`). Nessuna scrittura su `ns.objects`, quindi nessun `fw4 restart` provocato dal portale per questa funzione.
- Un PC si può bloccare solo se il suo MAC appartiene all'host set di quel laboratorio (risolto tramite i lease statici).
- CSRF su ogni POST; i permessi sono ricontrollati sull'azione, non solo all'apertura della pagina.

### 4.7 Hardening successivo (commit `b7b5ac3`)

- **Nessuna eliminazione delle regole laboratorio.** `rule_delete.php` rifiuta lato server qualsiasi regola il cui id è in `labs` (registrata, migrata o no) e registra il tentativo in `audit_log` (`rule_delete_denied`). In `index.php` il pulsante Elimina è nascosto su quelle righe.
- **Nessun toggle generico sulle regole laboratorio.** `rule_toggle.php` rifiuta **ogni** regola presente in `labs`, non solo quelle già migrate, e registra il tentativo (`rule_toggle_denied`). I laboratori si gestiscono solo da `lab.php` / `actions/lab_pc.php`.
- **Rollback se il database non si aggiorna.** Su migrazione e ripristino, dopo un `edit-rule` + `ns.commit` andati a buon fine, se l'`UPDATE` su `labs` fallisce il portale tenta di riscrivere sul firewall lo stato precedente (stessa sequenza: `assertRuleNotWideOpen`, `uci changes`, `edit-rule`, commit, `uci revert` in caso di errore). Scrive l'evento in audit (`lab_db_desync`) e mostra l'avviso **firewall e database da riallineare** con l'id della regola. La `nethCommit()` usata dal toggle e dall'elimina delle regole *non* laboratorio non è stata modificata: continua a ignorare l'errore di commit, come previsto dal piano.
- **Riallineamento senza toccare il firewall.** L'azione `realign` è riservata al Super Admin, accetta solo POST, verifica il CSRF e prende il `GET_LOCK` sulla regola. Legge la regola dalla API, rifiuta se lo stato è invalido o equivalrebbe a una regola senza sorgente (aperta a tutta la LAN), e aggiorna **solo** la tabella `labs` (`migrated` e, se si torna all'host set, `hostset_id`) perché rispecchi il firewall. Non chiama `edit-rule`, `ns.commit` né altre scritture sul firewall. L'audit riporta lo stato prima e dopo (`lab_realign` oppure `lab_realign_denied`).

---

## 5. Procedura di emergenza

Se si sospetta un blocco più ampio del laboratorio interessato (navigazione assente anche su PC fuori da quel lab):

1. **Aprire subito l'interfaccia di NethSecurity** e **disabilitare** la regola `Drop-Lab*` coinvolta (o tutte e otto, se non è chiaro quale). Le regole sono già identificate per nome; non occorre cancellarle.
2. Controllare l'origine della regola:
   - deve esserci un host set (`ns_src`) **oppure** una lista MAC non vuota;
   - se la lista MAC è vuota e non c'è host set, **non abilitare** la regola; inserire almeno il segnaposto `02:00:00:00:00:00` e lasciarla spenta, oppure ripristinare l'host set originale.
3. Verificare se ci sono **modifiche UCI in sospeso** (stesso punto in cui NethSecurity chiede di applicare o scartare le modifiche). Applicarle o scartarle lì, consapevolmente: un commit applica *tutte* le pending firewall.
4. Dal portale, se la regola era stata migrata e lo snapshot è presente: **«Ripristina regola originale»**. La regola torna all'host set e resta **disattivata**. Poi, solo dopo aver controllato l'origine in UI, si decide se riattivarla.
5. Se il portale si rifiuta di operare con il messaggio sulle modifiche non applicate: non insistere dal portale; risolvere prima lo staging in NethSecurity (punto 3) e riprovare.

In condizioni normali non è necessario fare commit o revert a mano dal tecnico: ci pensa il portale. Intervenire a mano serve proprio quando qualcosa è andato storto o quando lo staging è stato lasciato dall'interfaccia web.

### Se compare l'avviso «Firewall e database da riallineare»

Il riferimento è sempre il **firewall**: è lui che decide cosa viene davvero bloccato. Il database del portale deve solo rispecchiarlo. Lo fa un **Super Admin** dal portale, senza bisogno di accedere al server.

1. Aprire la pagina del laboratorio indicato nell'avviso (l'id della regola è nel messaggio).
2. Se l'avviso dice che lo stato sul firewall **non è valido** (regola senza sorgente, lista MAC vuota senza segnaposto, o stato non riconosciuto): **non** premere Riallinea. Controllare e correggere a mano su NethSecurity (host set oppure lista MAC con almeno il segnaposto `02:00:00:00:00:00`; mai una regola `lan → wan` DROP senza origine). Poi ricaricare `lab.php`.
3. Se l'avviso resta ma lo stato è valido, il Super Admin preme **Riallinea DB ← firewall**. L'operazione aggiorna solo `labs` e non scrive sul firewall.
4. Controllare l'`audit_log` (evento `lab_realign`, con stato prima e dopo).
5. Se il riallineamento è stato rifiutato, o se un rollback automatico dopo un UPDATE fallito non è riuscito: verificare la regola in NethSecurity (origine e stato abilitato/disabilitato), sistemarla a mano se serve, poi ripetere dal punto 2.

«Ripristina regola originale» resta disponibile solo se in `labs` c'è già lo snapshot `original_rule_json`. L'azione Riallinea **non** lo crea.

---

## 6. Procedura di prova raccomandata (un solo laboratorio)

Non migrare tutti i laboratori insieme. Sceglierne **uno**, di preferenza in un orario in cui si può verificare di persona.

1. Applicare `schema.sql` (tabella `labs`) sul database del portale, se non è già presente.
2. Connettere il portale al firewall (se non lo è già) e, come Super Admin, usare «Registra laboratori». Controllare che le otto regole compaiano con il badge LAB e il link alla pagina, **senza** che nulla sia stato ancora modificato sul firewall.
3. Aprire **un solo** laboratorio. I selettori devono essere disabilitati (non ancora migrato).
4. «Passa al controllo MAC». Verificare in NethSecurity che quella regola:
   - sia **disattivata**;
   - non abbia più `ns_src`;
   - abbia `src_mac` = solo `02:00:00:00:00:00`.
5. Da un PC **fuori** da quel laboratorio, confermare che la navigazione funziona ancora.
6. Bloccare **un** PC del laboratorio. Verificare: quel PC non naviga verso WAN; gli altri PC dello stesso lab navigano; un PC fuori dal lab naviga.
7. Sbloccare lo stesso PC: torna a navigare; la regola, se era l'unico bloccato, deve risultare di nuovo **spenta** con solo il segnaposto.
8. Provare «Blocca tutti» e «Sblocca tutti» sullo stesso laboratorio, ripetendo il controllo del PC esterno.
9. Solo a prova conclusa, e se si vuole tornare al comportamento precedente: «Ripristina regola originale» e verificare in UI che l'host set sia di nuovo presente e la regola spenta.

Se un passo non torna, fermarsi e usare la procedura di emergenza. Non migrare un secondo laboratorio finché il primo non è stato verificato.

---

## 7. Limiti noti e avvertenze residue

- **Stesso segmento L2.** Il filtro `src_mac` di nftables/fw4 vede il MAC Ethernet del pacchetto in arrivo sul firewall. Funziona se i PC del laboratorio sono sullo stesso segmento di livello 2 del firewall (o se il MAC è conservato). Con routing intermedio, VLAN che riscrivono il layer 2, o un altro hop che maschera il MAC, il blocco per MAC può non applicarsi. In quel caso la regola migrata non proteggerebbe come previsto: va verificato sul campo nel lab di prova.
- **Spoofing del MAC e schede USB / adattatori extra.** Un PC può cambiare MAC o uscire con un'altra interfaccia. Il portale blocca il MAC del lease statico, non «la persona» o «il computer fisico».
- **Appartenenza dei PC.** L'elenco in pagina deriva dall'host set e dai lease DHCP **statici**. Un riferimento nell'host set che non è un lease statico viene ignorato (e scritto nel log). PC senza lease statico non compariranno e non potranno essere bloccati per MAC.
- **Il blocco resta un DROP lan → wan.** Non è un isolamento completo del PC (traffico verso altre zone o verso la LAN può restare possibile, come già oggi).
- **Da NethSecurity la guardia del portale non interviene.** Per questo esiste il MAC segnaposto. Non abilitare a mano una regola laboratorio senza origine.
- **`nethCommit()` delle azioni già esistenti** (toggle ed elimina delle regole *non* laboratorio) continua a ignorare un eventuale errore di commit, come previsto dal piano. Le scritture sui laboratori usano invece `nethCommitOrFail`.
- Se, dopo un `edit-rule` riuscito, falliscono sia l'`UPDATE` su `labs` sia il rollback automatico sul firewall, i due sistemi restano divergenti. Comparirà l'avviso: occorre controllare a mano su NethSecurity e poi, se lo stato è valido, usare **Riallinea**.
- **Riallinea non scrive lo snapshot** `original_rule_json`. Se la migrazione è andata a buon fine sul firewall ma l'UPDATE su `labs` è fallito, dopo il riallineamento «Ripristina regola originale» può non essere disponibile finché non esiste uno snapshot. In quel caso si torna all'host set solo da NethSecurity, poi si riallinea di nuovo il database.
- L'utente API del firewall deve poter chiamare, oltre a `ns.firewall`, `ns.commit`, `ns.objects` e `ns.dhcp` in lettura, anche **`uci changes` e `uci revert`**. Se l'ACL del token le rifiuta, il portale si ferma e non scrive: è voluto. In tal caso va esteso il permesso dell'utente API, non aggirata la sequenza.

---

## 8. Note di dispiegamento sul server nuovo

Server: **192.168.8.4** (Ubuntu, hostname `didattica`).

- Percorso applicazione: `/var/www/phpsiti/iisvittuone/ns8-firewall-portal`
- Utente PHP-FPM: `phpsiti`
- Costanti del database: `/etc/phpsiti/db.php`, caricato tramite `auto_prepend`. Non inserire password o DSN in questo documento, né nel repository.
- Non sovrascrivere `config.local.php` in un aggiornamento del codice.
- Creare (o allineare) la tabella `labs` eseguendo le istruzioni di `schema.sql` sul database già usato dal portale. Non servono le `CREATE DATABASE` / `CREATE USER` se il database esiste già: basta la `CREATE TABLE IF NOT EXISTS labs`.
- Dopo la copia dei file, controllare permessi di lettura per `phpsiti` e che il portale segnali la tabella presente (in assenza, `index.php` mostra l'avviso di applicare `schema.sql`).
- Solo a dispiegamento avvenuto: prova su **un solo** laboratorio, come al paragrafo 6.
- DHCP, proxy e DNS restano in carico al tecnico di rete e non fanno parte di questa modifica al portale.

---

## 9. Sintesi

Il codice nel repository attua il piano approvato e l'hardening del 5 dicembre 2026 (`b7b5ac3`). Le protezioni decisive contro un blocco di tutta la LAN sono: **non lasciare mai `src_mac` vuoto** (MAC segnaposto), **rifiutare l'abilitazione senza sorgente reale**, **non scrivere se ci sono già modifiche UCI in sospeso**, **annullare lo staging se `edit-rule` o il commit falliscono**, **ripristinare sempre a regola spenta**, **non toccare gli host set**, **non eliminare né fare il toggle generico delle regole in `labs`**, **riallineare il database al firewall senza scriverci sopra**. Il collaudo va fatto su un laboratorio alla volta, controllando sempre che un PC esterno al lab continui a navigare.
