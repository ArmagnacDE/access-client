# access-client

Google- und 1Password-Zugänge als ein Paket ohne Fremd-Abhängigkeiten (Node ≥ 22, natives `fetch`), dazu für
Agenten-Sessions der nur lesende Befehl `access-read` und der Entwurfs-Befehl `access-mail` (nie senden).

**Herkunft:** Die sechs Module stammen aus dem privaten Repo `ArmagnacDE/shopify`, Commit `bb77df66` (15.11.2026),
Dateien `lib/google-auth.js`, `lib/gmail.js`, `lib/drive.js`, `lib/sheets.js`, `lib/op-vault.js`, `lib/op-token.js`;
`getServiceAccountToken` aus Commit `1697190a`.
Die Historie bleibt dort; dieses Repo beginnt mit einem frischen Stand. Schnittstellen sind gleich geblieben,
Abweichungen stehen unter „Änderungen gegenüber der Herkunft“.

| Unterpfad | Inhalt |
|---|---|
| `access-client/google-auth` | Access-Tokens: Inhaber-Token (`token.json`), Token-Datei je Postfach mit Scope-Prüfung, Dienstkonto, delegiertes Dienstkonto; Dienstkonto-Schlüssel als Datei oder ab v1.8.0 als Wert |
| `access-client/gmail` | Gmail mit Wächter: **nie senden**, Entwürfe nur über `drafts`, Lesen nur über feste GET-Pfade, Sicherheitsmails (konfiguriertes Label) gesperrt |
| `access-client/drive` | Drive v3 (Lesen und Schreibwege) |
| `access-client/sheets` | Sheets v4 (Lesen und Schreibwege) |
| `access-client/op-vault` | 1Password-Tresore unter zwei Schreibweisen (mit und ohne Präfix) |
| `access-client/op-token` | 1Password-Service-Account-Token aus einer Liste von Dateien (Rechte genau 600, kein stiller Rückfall) |
| `access-client/op-read` | `op read`, `op vault get`, `op item get` (Kopf, Einmal-Code), ab v1.6.0 `op vault list` und `op whoami` (nur Namen), ab v1.8.0 `op document get` an einer geprüften Stelle (ab v1.1.0) |
| `access-client/read` | der Lese-Befehl `access-read` als Funktion `run(argv)` |
| `access-client/security-mail` | Merkmale von Sicherheitsmails (Betreffe, Absender): eine Liste für Gmail-Filter und Wächter (ab v1.3.0) |
| `access-client/gmail-setup` | Sperr-Label und Filter je Postfach anlegen, nur Fehlendes, nie löschen (ab v1.3.0) |
| `access-client/mail-guard` | Mail-Wächter: Filter, Weiterleitungen und Delegierungen gegen den gesicherten Stand, Gesendete mit unbekanntem Client, 2FA-Mails ohne Sperr-Label; nur lesend, dazu der Befehl `mail-guard` (ab v1.4.0) |
| `access-client/mail` | `draftMail`: ein Mail-Entwurf über das delegierte Dienstkonto, auch als Antwort in einen Verlauf, ab v1.14.0 mit `replace` anstelle eines vorhandenen Entwurfs (ab v1.14.1 auch einer neuen Mail ohne Ausgangsmail); der Kern von `access-mail draft` (ab v1.3.0). `access-client/mail` exportiert kein Löschen; das gibt es als Befehl (`draft-delete`) und einzeln als `deleteCheckedDraft` in `access-client/gmail` (ab v1.15.0, ohne Sicherung) |
| `access-client/mail-service` | Client des Mail-Entwurfsdienstes (ab v1.17.0, S560): `MAIL_SERVICE_TOKEN`, `mailServiceSocket`, `mailServiceFetch`; der Dienst selbst ist der Befehl `mail-draft-service` |
| `access-client/read/google` | nur lesende Drive- und Sheets-Aufrufe mit übergebenem Token (nur GET auf feste Pfade), dieselben, die `access-read` nutzt; für Werkzeuge, die ihr Token selbst holen, z. B. OpenClaw-Lesewerkzeuge (ab v1.2.0) |

Im Repo liegen keine Zugangsdaten. Google-Credentials erwartet das Paket unter `~/.config/gsheets/` (ersetzbar mit
`GOOGLE_CONFIG_DIR`), 1Password-Tokens dort, wo die Konfiguration des Aufrufers sie nennt.

## Einbinden (Tag-Pin)

```json
"dependencies": { "access-client": "github:ArmagnacDE/access-client#v1.0.0" }
```

Nutzende Repos bauen eine dünne Hülle je Modul unter dem alten Pfad und setzen dort ihre eigene Konfiguration, z. B.:

```js
// lib/gmail.js
import { configureGmailGuard } from 'access-client/gmail';
configureGmailGuard({ blockedLabel: 'no-read', sendBlockedReason: 'Versand nur durch den Inhaber (nur Entwürfe)' });
export * from 'access-client/gmail';
```

## Gmail-Wächter

- **Senden ist gesperrt.** `gmail.compose` und `gmail.modify` könnten laut Google senden (`messages.send`,
  `drafts.send`); einen Nur-Entwurf-Scope gibt es nicht. Deshalb läuft jeder Aufruf durch `assertNoSend`, und
  `gmailPost` lässt nur `drafts` und `drafts/<id>` zu. `test/gmail-send-guard.test.mjs` verbietet Versand-Endpunkte
  im ganzen Paket. Jedes nutzende Repo behält seinen eigenen Repo-Scan.
- **Sicherheitsmails gesperrt.** `configureGmailGuard({ blockedLabel })` nennt das Label, das ein Gmail-Filter an
  Passwort-Reset-, Login-Code- und 2FA-Mails hängt. Ohne diese Konfiguration liest kein Inhaltspfad (fail-closed).
  Jede Suche bekommt `-label:<name>`, jede Mail und jeder Verlauf wird vor dem Inhalt geprüft. Die Konfiguration gilt
  einmal je Prozess; ein zweiter Aufruf mit anderen Werten wirft. Fehlt das Label im Postfach, gibt es standardmäßig
  eine Warnung und es wird weitergelesen (Verhalten für bestehende Jobs); mit `requireLabel: true` liest dann kein
  Inhaltspfad. `access-read` setzt `requireLabel: true`.
- **Sicherheitsmails auch ohne Label (ab v1.3.0):** Mit `configureGmailGuard({ …, blockSecurityContent: true })`
  schließt jede Suche zusätzlich die Merkmale der zwei Sicherheits-Filter aus (`-subject:(…) -from:(…)`), und Mail,
  Verlauf und Anhang werden vor dem Inhalt an From und Subject geprüft (Prüfabruf `format=metadata`). Grund: Gmail-Filter
  wirken nur auf neue Mails. Die Liste steht einmal in `src/security-mail.js` und speist auch die Filter der
  Einrichtung (`scripts/security-label.mjs`). `access-read`, `access-mail` und openclaw-tools setzen es.
- **Verlaufsliste nur als IDs (ab v1.9.0):** `gmailGet({ path: 'history', params: { startHistoryId, historyTypes?,
  maxResults?, pageToken? } })` liest `users.history.list` (Änderungen seit einer historyId). Der Wächter setzt
  `fields` selbst (`HISTORY_FIELDS`: je Eintrag `id` und für `messagesAdded`, `messagesDeleted`, `labelsAdded`,
  `labelsRemoved` nur `message(id,threadId)`, dazu `historyId`, `nextPageToken`) und baut die Antwort daraus neu auf:
  `snippet`, `payload`, `labelIds`, `raw`, `headers` und alles Unbekannte fallen weg, auch wenn Google sie liefert.
  Andere Parameter (`labelId`, `format`, `q`, …), andere `historyTypes`, `maxResults` über 500 und jeder Pfad unter
  `history/` werden vor dem Abruf abgelehnt; eine kaputte Antwort (auch ein Eintrag ohne `id` oder eine unvollständige
  Änderung) ist ein Fehler (`code` `GMAIL_HISTORY_INVALID`, Text beginnt mit `Gmail-Verlaufsliste (history): `), nie
  „keine Änderung“. IDs und historyId kommen immer als Text. IDs gesperrter Mails sind kein Inhalt;
  ihr Abruf (`messages/<id>`, `threads/<id>`) bleibt gesperrt. Nur mit konfiguriertem Wächter.
- **Feste Fehlercodes (ab v1.9.0):** `GmailReadError.code` ist `GMAIL_PATH_NOT_ALLOWED` (Lesepfad nicht freigegeben)
  bzw. `GMAIL_PARAM_NOT_ALLOWED` (Parameter oder Wert für `history` nicht freigegeben), beide mit `status === null` und
  ohne Abruf; die Texte der Fehler bleiben wie bisher. Gmail-Fehler tragen weiter `status` (z. B. 404 für eine
  abgelaufene historyId) und `code === null`.
- **Eine Ausnahme:** `readPortalCodeMails` liest Einmal-Codes für Portal-Logins, nur von Absendern aus
  `codeMailSenders` (Pflichtparameter des Aufrufers), nur aus den letzten 20 Minuten.
- **Entwurf mit Profil-Prüfung:** `createCheckedDraft({ token, expectedMailbox, to, subject, html | text, attachments, cc, reply })`
  legt genau einen Entwurf an, und nur, wenn das Gmail-Profil des Tokens `expectedMailbox` ist. Bei 5xx oder
  Verbindungsabbruch kein zweiter Versuch (der Entwurf kann trotzdem entstanden sein), Fehler mit „NICHT wiederholen“.
- **Anlegen und Ändern ist genau eine Anfrage (S566):** `gmailPost` schreibt über `node:https` statt über `fetch`, auch im
  Mail-Entwurfsdienst, weil `fetch` einer 307/308 folgt und bei 421 von selbst wiederholt, jeweils mit dem ganzen Entwurf.
  Antwortet Gmail mit 3xx oder 421, wirft `gmailPost` (`status` am Fehler), der Ausgang ist unklar. Die Antwort hat nur `ok`,
  `status` und `json()`. Dass der Transport `node:https` ist, hängt an der Erkennung von Nodes eigenem `fetch` (am Quelltext); die
  CI prüft das mit Node 22, 24 und dem Node-Paket von Ubuntu 26.04, mit dem der Dienst läuft (S569). Ein eigener
  `fetchImpl` bleibt der Transport (so ersetzen ihn Tests): Weiterleitungen sind dort aus (`redirect: 'manual'`), die Wiederholung bei 421 lässt sich nicht abschalten, wenn er selbst `fetch` ruft. Auch ein
  ersetztes globales `fetch` bleibt der Transport, egal ob vor oder nach dem Laden ersetzt.
- **Entwurf ersetzen (ab v1.14.0):** `updateCheckedDraft({ …wie oben, messageId, previousRaw, reply: { threadId, … } })`
  ändert genau den Entwurf mit dieser Nachrichten-ID in diesem Verlauf (PUT `drafts/<id>`), mit denselben Prüfungen und
  ohne zweiten Versuch. Die Entwurfs-ID löst `resolveDraftId` vorher auf (holt nur IDs, festes `fields`). Direkt vor dem
  PUT wird der eine Entwurf noch einmal gelesen und mit `previousRaw` verglichen, der gesicherten Fassung: Eine von Hand
  weitergeschriebene bleibt stehen, auch wenn Gmail die Nachrichten-ID nicht gewechselt hätte. Der Inhalt verlässt die
  Prüfung nicht. Die alte Fassung ist nach dem PUT weg; sichern muss der Aufrufer (`draftMail` tut es). `gmailGet` lässt
  `drafts` weiter nicht zu. Für einen Entwurf, der allein in seinem Verlauf liegt, ab v1.14.1 `standaloneThreadId` statt
  `reply`: Dann darf die Antwort einen anderen Verlauf nennen (`threadId` im Ergebnis), mit `reply` bleibt das ein Fehler.
- **Entwurf löschen (ab v1.15.0):** `deleteCheckedDraft({ token, expectedMailbox, draftId, messageId, threadId, previousRaw, pending })`
  ist der einzige Weg zu einem DELETE und kennt nur `drafts/<id>`; Nachrichten und Verläufe löschen, Papierkorb,
  `batchDelete` und jeder Versand bleiben gesperrt. Gmail löscht endgültig, ohne Papierkorb. Vorher prüft die Funktion
  Profil, Entwurfs-ID, Nachrichten-ID, Verlauf und Inhalt wie beim Ersetzen; fehlt einer der weiteren Entwürfe in `pending`
  (`[{ draftId, messageId, threadId }]`) in derselben Liste, löscht sie nichts und nennt ihn in `fehlend` am Fehler. Das
  Löschen ist genau eine Anfrage über `node:https`, nicht über `fetchImpl`: `fetch` folgt einer 307 und wiederholt bei 421
  von selbst. Tests ersetzen es mit `deleteImpl`, sonst ginge es ins echte Netz. Sicher nichts gelöscht: Fehler mit
  `nichtsGeschrieben: true` (vor dem Aufruf oder Absage 4xx außer 421 als Fehler-JSON der Gmail-API); jede andere Antwort außer 2xx und
  jeder Abbruch: „evtl. gelöscht“. Nur lesend dazu: `checkedDraftId` (Entwurfs-ID zur Nachrichten-ID, mit Profil-Prüfung),
  `draftExists` (gibt es den Entwurf noch? „Nein“ nur bei Gmails eigenem 404 `notFound`, am Fehler `GmailReadError.notFound`)
  und `draftUnchanged` (steht er nachweislich unverändert da?). Kein neuer Scope: `gmail.compose`.

## Dienstkonto-Token: Wiederholung bei vorübergehenden Fehlern (ab v1.12.0)

Der Token-Abruf per JWT-Bearer (`getAccessToken` mit Dienstkonto, `getDelegatedToken`, `getServiceAccountToken`)
versucht es bis zu dreimal, mit 1 s und 3 s Pause (`TOKEN_RETRY_DELAYS_MS`), wenn der Token-Endpunkt vorübergehend
scheitert: Netzfehler oder Zeitlimit (nicht: Redirect), HTTP 5xx, 408 oder 429, `error` `internal_failure`,
`server_error` oder `temporarily_unavailable` (dieselbe Liste wie Googles google-auth-library-python). Dauerhafte Fehler
(`invalid_grant`, `invalid_scope`, `unauthorized_client`, Redirect …) brechen wie bisher sofort ab; `unauthorized_client`
ist laut Google-Doku (oauth2/service-account, Fehlertabelle) ein Konfigurationsfehler der domänenweiten Delegierung. Nach mehreren Versuchen endet die Meldung
mit „(3 Versuche)“, nach einem bleibt sie wörtlich wie bisher. `getDelegatedToken` und `getServiceAccountToken` nehmen
optional `retryDelaysMs` (Tests: `[0, 0]`; `[]` heißt ein Versuch). Anlass (S337 „Restpunkte nach S129“): Die
Bestellkette brach 26.11.–10.12.2026 sechsmal bei ~463 Läufen am Token-Endpunkt ab, der nächste Lauf ging jeweils durch.
Abgedeckt sind davon die drei `internal_failure`; die drei `unauthorized_client` bleiben bewusst ohne Wiederholung.
Höchstens fünf Pausen zählen (längere Listen werden gekürzt). Wirksam in einem nutzenden Repo erst mit dem Tag-Pin
`#v1.12.0`.

## Google-Dienstkonto-Schlüssel als Wert (ab v1.8.0)

Der Schlüssel muss nicht mehr als Datei liegen (S40 „Google-Schlüssel ohne Datei“): Er kommt z. B. per
`opDocumentGet` aus 1Password und bleibt im Speicher.

```js
import { waehleToken } from 'access-client/op-token';
import { opDocumentGet } from 'access-client/op-read';
import { parseServiceAccountKey, getDelegatedToken } from 'access-client/google-auth';

const { token } = waehleToken(['~/.config/op/jobs.token']);
const buf = await opDocumentGet({ vault: 'team-office', item: 'sa-jobs', token });
let key;
try { key = parseServiceAccountKey(buf, { clientId: '1000…' }); } finally { buf.fill(0); }
const at = await getDelegatedToken({ key, sub: 'postfach@example.org', scopes: ['https://www.googleapis.com/auth/gmail.readonly'] });
```

- `parseServiceAccountKey(wert, { clientId? })`: Objekt, JSON-Text oder Buffer → flache Kopie. Prüft nur die Form
  (`type` = `service_account`, `client_email`, `private_key` als lesbarer Schlüssel) und mit `clientId` das richtige
  Konto (Aufrufer sollten sie immer mitgeben: op findet Einträge auch über den Titel). Meldungen
  nennen nie den Inhalt (auch nicht die Meldung von `JSON.parse`). Den Buffer nullt der Aufrufer.
- `getDelegatedToken({ key, sub, scopes, … })` und `getServiceAccountToken({ key, scopes, … })`: `key` statt `datei`,
  genau eins von beiden (beides → Abbruch vor jedem Abruf). `datei` bleibt wie bisher.
- `getAccessToken()` (Sheets, Drive): `GOOGLE_SERVICE_ACCOUNT_KEY` (JSON-Text) statt `GOOGLE_SERVICE_ACCOUNT_FILE`,
  auch für Kindprozesse, die die Umgebung erben; beide zugleich → Abbruch. Eine gesetzte, aber leere
  `GOOGLE_SERVICE_ACCOUNT_KEY` bricht ab (nie still zurück auf den Inhaber-Token).
  `serviceAccountSource()` sagt ohne Inhalt, welche Quelle gilt (`'key'`, `'file'` oder `null` = Inhaber; beide →
  wirft), für Aufrufer, die die Zugangsart vorab prüfen oder melden.
- **Mischbetrieb:** `GOOGLE_SERVICE_ACCOUNT_KEY` nur setzen, wenn **jeder** erbende Prozess access-client ab v1.8.0
  lädt. Ältere Versionen kennen die Variable nicht und nehmen still den Inhaber-Token, wenn `token.json` oder
  `GOOGLE_OAUTH_*` vorhanden ist; beide Variablen übergangsweise zu setzen geht nicht (v1.8.0 bricht dann ab).
- **Entziehen:** `process.env.GOOGLE_SERVICE_ACCOUNT_KEY = ''` (bricht ab), nicht `delete` (danach gälte wieder der
  Inhaber-Token). `GOOGLE_SERVICE_ACCOUNT_SCOPES` gilt
  für beide. Ohne beide Variablen wie bisher der Inhaber-Token.
- Caches hängen am Fingerabdruck (SHA-256 über `client_email` und `private_key`), nicht am Wert: ein anderer
  Schlüssel bekommt nie das Token des vorigen, auch bei gleichem Kontonamen.
- Grenze: Ein Wert in der Umgebung ist für denselben Benutzer lesbar (`/proc/<pid>/environ`), wie eine Datei im
  Laufordner; gewonnen ist, dass nichts auf einen Datenträger und nichts aufzuräumen bleibt. Kindprozesse, die den
  Schlüssel nicht brauchen, bekommen die Variable nicht (Sache des Aufrufers).

## 1Password lesen: `op-read`

```js
import { waehleToken } from 'access-client/op-token';
import { opRead, vaultGetMit, OpItemMissingError } from 'access-client/op-read';
import { tresorSuche } from 'access-client/op-vault';

const { token } = waehleToken(['~/.config/op/jobs.token']);
const wert = await opRead({ ref: 'op://team-x/eintrag/credential', token }); // Buffer
const suche = tresorSuche({ vaultGet: vaultGetMit(token), prefix: 'team-' });
```

- `opRead({ ref, token, exec?, timeoutMs?, maxBytes?, path? })` → `Buffer` (ohne Zeilenende, nie leer). Ein Aufruf,
  kein Wiederholen.
- Der Kindprozess bekommt genau `PATH`, `HOME` und `OP_SERVICE_ACCOUNT_TOKEN`. `PATH` ist fest
  (`/usr/local/bin:/usr/bin:/bin`), nicht geerbt; ein anderer nur über `path`. Das Token steht nie in argv oder
  `process.env`, und kein Name in argv darf wie ein Token aussehen. Der Verweis wird geprüft:
  `op://<Tresor>/<Eintrag>[/<Abschnitt>]/<Feld>`, ohne `?`-Parameter.
- Fehler: die maßgebliche `[ERROR]`-Zeile von stderr, gekürzt, Token geschwärzt; stdout nie (im Fehlerfall genullt).
  Das ganze stderr hängt nicht aufzählbar als `opStderr` am Fehler. „Gibt es nicht“ ist `OpItemMissingError` mit
  `was` = `tresor`, `eintrag` oder `feld`, mehrere Treffer `OpItemAmbiguousError`, alles andere `OpReadError`.
  Eingeordnet wird nur bei normalem Exit-Code; Zeitüberschreitung, Signal oder Ausgabelimit sind immer ein Stopp.
  Das Ausgabelimit (`maxBytes`) meldet „Ausgabe zu groß (mehr als N Byte)“, nie „Zeitüberschreitung“, auch wenn der
  Kindprozess dabei beendet wurde (ab v1.5.3); es heilt nicht von selbst, Aufrufer wiederholen es nicht. Zu viel
  stderr heißt „Fehlerausgabe zu groß (mehr als N Byte)“ (eigenes Limit, der Wert selbst ist nicht zu groß).
  Die übergebenen Namen werden vor der Einordnung aus der Meldung entfernt, damit ein Name wie „isn't a vault …“
  nichts verschiebt.
- `opVaultGet({ vault, token })` → `{ id, name }`; `vaultGetMit(token)` passt als `vaultGet` für `tresorSuche`.
- `opItemHead({ vault, item, token })` → `{ id, title, fieldLabels }`: Kopf eines Eintrags ohne Werte (der
  Antwortpuffer wird genullt; Kopien in Strings bleiben bis zur Speicherbereinigung im Speicher, nach außen geht
  nichts). Ob der Titel passt, prüft der Aufrufer (`op item get` findet auch über Domain oder ID). Liegt ein Tresor
  in zwei Schreibweisen vor: `opItemHead` als `holen` für `einEintrag`, erst danach lesen.
- `opVaultList({ token })` → Tresornamen, die das Token sieht (sortiert, ohne IDs); `opWhoami({ token })` →
  `{ typ, email, url }` (z. B. `SERVICE_ACCOUNT`). Beide für die Diagnose `access-read access --check` (ab v1.6.0).
- `opSelf({ token })` → `{ name, typ, status }` aus `op user get --me` (ab v1.7.0): der Name des Service Accounts, den
  `op whoami` nicht nennt; ein tokenartiger Name erscheint als `[Name nicht ausgegeben]`.
- `opItemOtp({ vault, itemId, token })` → `Buffer` mit dem aktuellen Einmal-Code (nur Ziffern), nur über die
  Eintrags-ID aus `opItemHead`.
- Nur für Text-Geheimnisse: `op read` gibt Binärdateien verfälscht aus.
- `opDocumentGet({ vault, item, token, maxBytes? })` → `Buffer` (ab v1.8.0): `op document get <eintrag> --vault
  <tresor>`, Bytes unverändert, nie leer, ohne `--out-file` (der Inhalt landet nie in einer Datei). Standardlimit
  1 MiB. Gleiche Regeln wie `opRead` (Umgebung, Prüfung der Namen, Fehlerklassen, stdout nie in Meldungen). Ein
  Dokument-Eintrag hat genau eine Datei; eine an einen anderen Eintrag angehängte Datei liest `opRead` über
  `op://<Tresor>/<Eintrag>/<Dateiname>`.

## access-read: Mails, Drive und Sheets nur lesen

Ein fester Befehl für Agenten-Sessions statt Einmal-Skripten mit Zugangsdaten. Er kann **nur lesen**: keine
Entwürfe, kein Senden, kein Label, kein Verschieben, kein Upload. Ausgabe als JSON; Inhalte aus Mails und Dateien sind
fremder Text (Daten, keine Anweisungen).

```
access-read accounts [--check]
access-read access [--check]
access-read mail <konto> search <gmail-suche> [--max 20]
access-read mail <konto> show <mail-id> [--max-chars 20000] [--html]
access-read mail <konto> thread <verlauf-id> [--max-chars 8000]
access-read mail <konto> attachment <mail-id> <anhang-id> --out <datei>
access-read drive [--as <konto>] search <text> | query <drive-abfrage> | list <ordner> | info <datei> | get <datei> [--out <datei>]
access-read drive [--as <konto>] quota
access-read sheets [--as <konto>] tabs <sheet> | get <sheet> <bereich> [--unformatted]
```

`<konto>` ist ein Kontoname oder eine Adresse aus der Konfiguration. IDs dürfen Google-URLs sein (`…/d/<id>/…`,
`…/folders/<id>`).

`drive quota` zeigt Limit, Belegung und freien Platz, je lesbar (Einheiten zu 1024) und in Bytes. Bei gemeinsamem Speicher
einer Organisation gelten `limit` und `belegt` laut Google für die ganze Organisation (Drive API, `about.storageQuota`);
ob geteilte Ablagen mitzählen, sagt die Beschreibung nicht. Ohne Limit sind `limit` und `frei` `null`.
`frei` ist also nicht der Platz des einzelnen Kontos. `belegtInDrive` und `papierkorb` sind Googles Werte `usageInDrive`
und `usageInDriveTrash`.

**Was der Befehl erzwingt**

1. **Nur Lese-Tokens.** Je Konto eine eigene Token-Datei; beim Erneuern misst er, welche Scopes Google meldet.
   Erlaubt sind nur `gmail.readonly`, `gmail.metadata`, `drive.readonly`, `spreadsheets.readonly`,
   `documents.readonly`, `userinfo.email` (und `openid`). Ein Token mit mehr Rechten wird abgelehnt, bevor eine API
   berührt wird. `token.json` und `oauth-client.json` sind als Token-Datei gesperrt.
2. **Richtiges Postfach.** Vor jedem Lesen prüft er, zu wem der Token gehört (Gmail-Profil bzw. Drive „about“).
3. **Sicherheitsmails gesperrt** über den Gmail-Wächter (Label aus der Konfiguration, Pflichtfeld), im strengen
   Modus: Fehlt das Label im Postfach, liest der Befehl keine Mail (`accounts --check` zeigt es).
4. **Nur GET auf feste Pfade.** `test/read-only.test.mjs` hält fest, dass der Lese-Befehl keine schreibende Methode
   und kein Schreibmodul kennt.
5. **Downloads nur mit `--out`** in einen der `downloadDirs` der Konfiguration (ohne Liste ist `--out` aus):
   absoluter Pfad, aufgelöster Zielordner (realpath) in einem Download-Ordner und in keinem Git-Repo, neue Datei mit
   Rechten 600, kein Überschreiben. Geprüft wird vor dem Laden; scheitert das Schreiben, bleibt nichts liegen.
6. **Fehlermeldungen geschwärzt** (Bearer-Header, Google-Tokens, Client-Secrets, PEM, `ops_…`).

### Diagnose: welche Zugänge hat diese Session (`access`, ab v1.6.0)

`access-read access [--check]` zeigt den Bestand an Zugangsdateien, **nie Werte** (kein Token, Refresh-Token,
Client-Secret, Schlüssel, keine Tresor-IDs oder Eintragsinhalte). Braucht keine `read.json`.

- `~/.config/op/` (ersetzbar mit `ACCESS_OP_DIR`): je Datei Pfad, Rechte, Eigentum und ob `op-token` sie nimmt
  (`*.token`, Rechte genau 600, eigener Benutzer, kein Symlink; sonst `grund`). Mit `--check` je brauchbarem
  Token `konto` (`op whoami`: Typ, Adresse, Konto-URL), ab v1.7.0 `name` (Name des Service Accounts, `op user get
  --me`; Fehler unter `nameFehler`) und `tresore` (`op vault list`, nur Namen), alles über `op-read`. Einträge liest
  der Befehl nie.
- `~/.config/gsheets/` (ersetzbar mit `GOOGLE_CONFIG_DIR`): je Datei Rechte und Typ (`oauth-token`,
  `dienstkonto` mit Adresse, `oauth-client`, `unlesbar`, `keine JSON-Datei`). Mit `--check`: Token-Dateien werden
  erneuert, `scopes` meldet Google (tokeninfo); Dienstkonten melden sich mit `spreadsheets.readonly` an
  (`anmeldung: ok` heißt: Schlüssel gilt). Ihre Delegierung sieht nur die Admin-Konsole.
- Fehler stehen je Datei unter `fehler` (Tresorliste bzw. Google-Prüfung) und `kontoFehler` (`op whoami`), nur als feste
  Meldung (Kategorie oder bekannter OAuth-Code), nie als Text von op oder Google; ein Fehler bricht den Lauf nicht ab.
  Der Befehl endet mit Exit 0, auch wenn Prüfungen scheitern: Die Befunde stehen in der Ausgabe.
- Ein tokenartiger Tresorname erscheint als `[Name nicht ausgegeben]`. Aufgefrischt wird nur gegen Googles
  Token-Endpunkt (fremde `token_uri`: nicht geprüft) und nur, wenn `oauth-client.json` im selben Ordner liegt, den auch
  `google-auth` liest. op-Aufrufe haben hier 15 s Zeitlimit.
- **Gleichzeitig, mit Gesamtzeitlimit (ab v1.7.0):** 1Password und Google laufen gleichzeitig, je Bereich höchstens 8
  Prüfungen auf einmal, `op whoami` und `op vault list` eines Tokens parallel. Nach 30 s (`zeitlimitSekunden` in der
  Ausgabe) endet der Lauf: Was bis dahin nicht fertig ist, hat `fehler: "Gesamtzeitlimit überschritten; nicht fertig
  geprüft"` und keine Teilergebnisse; Google-Aufrufe werden abgebrochen, op-Aufrufe bekommen höchstens die Restzeit.
  Gemessen auf claude (25.11.2026, 11 Tokens, 10 Google-Dateien): vorher 6,6–9,9 s, nachher 1,1 s, gleiche Ausgabe.

### Konfiguration

`~/.config/access-client/read.json` (Pfad ersetzbar mit `ACCESS_READ_CONFIG`), Pflicht. Nur Adressen, Dateinamen
unter `~/.config/gsheets/` und das Sperr-Label, keine Geheimnisse:

```json
{
  "accounts": {
    "shop": { "email": "shop@example.org", "token": "token-read-shop.json" },
    "owner": { "email": "owner@example.org", "token": "token-read-owner.json" },
    "support": { "email": "support@example.org", "delegated": "sa-reader.json" }
  },
  "filesAccount": "owner",
  "gmailBlockedLabel": "no-read",
  "downloadDirs": ["~/downloads/agent", "/tmp/agent-1000"]
}
```

- `token`: OAuth-Token-Datei (`refresh_token`, optional `client_id`/`client_secret`, sonst aus `oauth-client.json`),
  erzeugt mit einer Anmeldung nur mit Lese-Scopes.
- `delegated`: domänenweit delegiertes Dienstkonto; je Aufruf wird genau ein Lese-Scope angefragt.
- `filesAccount`: Konto für `drive`/`sheets` ohne `--as` (ohne Eintrag ist `--as` Pflicht).
- `downloadDirs`: Ordner, in die `--out` schreiben darf (absolut oder `~/…`, höchstens 10).
- `mailDelegation` (ab v1.3.0): `{ "key": "sa-mail.json", "domains": ["example.org"] }`. Mail (Lesen mit `access-read`,
  Entwürfe mit `access-mail`) geht dann für **jedes echte Postfach** der Domains über dieses domänenweit delegierte
  Dienstkonto: Adresse, Kontoname oder Kurzname (`hello` → `hello@<einzige Domain>`). Angefragt wird je Aufruf genau ein
  Scope (`gmail.readonly` zum Lesen, `gmail.compose` für Entwürfe). Ein Konto nur mit `email` (ohne `token`/`delegated`)
  ist dann ein reines Mail-Konto. Drive und Sheets bleiben bei den Konten. Aliase und Gruppen sind keine Postfächer
  (Google meldet `invalid_grant`).
- Eigene Datei `draft-links.json` im selben Ordner (ab v1.16.0, optional): `{ "support@example.org": "https://app.example.org/drafts/" }`.
  Führt eine eigene Oberfläche das Postfach, ist `link` in der Ausgabe von `access-mail draft` dieser Anfang plus die
  Verlauf-ID des Entwurfs (`verlauf`), sonst wie bisher der Link auf die Entwürfe in Gmail. Volle Adresse (Groß- und
  Kleinschreibung egal), `https`, am Ende `/` oder `-`, ohne Abfrage und Anker; `_doc` ist erlaubt. Kaputt: Exit 1 vor
  jedem Netzzugriff. Ältere Versionen lesen die Datei nicht, ein Rückweg braucht darum keine andere Konfiguration.
- Lese-Tokens **ohne** `gmail.metadata` erzeugen: Hat ein Token diesen Scope, lehnt Gmail Suche und `format=full` ab.

### Tokens erzeugen (ab v1.5.1)

Ein Konto mit `token` in `read.json` braucht eine OAuth-Token-Datei nur mit Lese-Scopes. `scripts/read-token.mjs`
erzeugt sie in zwei Schritten, weil der Inhaber im eigenen Browser zustimmt und die Sitzung keine Eingabe hat:

```
node scripts/read-token.mjs start --account <name>
node scripts/read-token.mjs finish --account <name> --url-file <datei mit der Weiterleitungs-URL>
```

- `start` zeigt die Anmelde-URL (Desktop-Client aus `oauth-client.json`, PKCE S256, `access_type=offline`,
  `login_hint` = Adresse des Kontos) mit genau `drive.readonly`, `spreadsheets.readonly`, `documents.readonly`,
  `userinfo.email`, `openid`. Zwischenstand (state, Verifier, kein Secret) unter
  `~/.local/state/access-client/read-token-<name>.json`, Rechte 600.
- Nach der Zustimmung landet der Browser auf `http://127.0.0.1:8765/…` („nicht erreichbar“ ist richtig); die ganze
  Adresse aus der Adresszeile geht an `finish`. Der Code darin ist ohne den Verifier dieser Maschine wertlos und verfällt
  nach Minuten.
- `finish` schreibt die Datei aus `read.json` (`token`) unter `~/.config/gsheets/` nur, wenn `state` passt, Google
  genau Lese-Scopes meldet (mindestens Drive und Sheets), ein `refresh_token` kommt und das angemeldete Konto
  (`id_token`) das aus `read.json` ist: neue Datei, Rechte 600, nie überschrieben, nur `refresh_token`, `scope`,
  `token_uri`. Die Ausgabe nennt nie ein Token. Gegenprobe: `access-read accounts --check`.
- Rückweg: nur die Datei löschen. **Nicht** unter myaccount.google.com/permissions den Zugriff der App entziehen: das Lese-Token nutzt denselben OAuth-Client wie `token.json`; ist es dasselbe Google-Konto, wären damit alle Refresh-Tokens dieses Clients ungültig, auch der Haupt-Token (reviewer S137).

### Installieren für Sessions

```
scripts/install-cli.sh v1.3.0
```

legt `~/.local/share/access-client/v1.3.0/` schreibgeschützt aus dem Tag an und setzt `~/.local/bin/access-read` und
`~/.local/bin/access-mail` darauf. Eine Freigaberegel für Sessions nennt dann nur den Befehl `access-read`; was er ausführt, ist ein getaggter
Stand, kein Arbeitsverzeichnis.

**Update:** mail-replies (james-config, `workspace/support/skills/mail-replies/mail-replies.mjs`) hängt an Exit 2 =
nichts angelegt (Exit-Vertrag unter access-mail). Bei neuer Version Vertragstest grün (`npm test`, Tests „S360: …“) und
den Versionskommentar in mail-replies.mjs nachziehen.

## access-mail: Entwürfe, nie senden (ab v1.3.0)

```
access-mail draft --from <postfach> --to <adresse>[,…] --subject <betreff> (--body <text> | --body-file <datei>)
                  [--cc <adresse>[,…]] [--html] [--attach <datei>]…
                  [--replace <nachrichten-id des alten Entwurfs>]
access-mail draft --from <postfach> --reply-to <mail-id> (--body … | --body-file …) [--to …] [--subject …] [--no-quote]
                  [--replace <nachrichten-id des alten Entwurfs>]
```

- Legt **einen** Entwurf im gewählten Postfach an (über `mailDelegation`, Scope `gmail.compose`), prüft vorher das
  Gmail-Profil. Antwort: Verlauf, `In-Reply-To`/`References`, Empfänger aus `Reply-To` bzw. `From`, Betreff „Re: …“;
  die Ausgangsmail geht durch den Wächter (Sicherheitsmails gesperrt).
- **Bisheriger Verlauf unter der Antwort (ab v1.21.0, S578, Sascha 27.12.2026):** Eine Antwort trägt unten alle früheren
  Nachrichten des Gmail-Verlaufs, neueste zuerst, jede einmal, je mit Absender und Datum, auch wenn der Kunde sie nicht
  mitgeschickt hat. Gebaut wird er aus dem frisch gelesenen Verlauf (`threads/<id>`, `format=full`), nie aus dem Zitat eines
  alten Entwurfs; `--replace` ergibt ihn also wieder genau einmal. `--no-quote` (Bibliothek: `quote: false`) lässt ihn weg
  und liest wie bisher nur Kopfzeilen.
  - *Aufbau:* genau der der Support-App („Am 24.11.2026 um 10:00 Uhr schrieb …:“, HTML als `gmail_quote`, Klartext als
    „> “-Block, darin ältere Nachrichten mit „> >“). Sie vergleicht das Zitat jedes Entwurfs wörtlich mit dem Gespräch und warnt
    bei jeder Abweichung. Darum keine eigenen Köpfe, Hinweise oder Umbrüche einbauen; siehe „Vertrag mit der Support-App“.
  - *Wer was sieht:* Mit geht nur, woran **jeder** Empfänger des Entwurfs (An und Cc, auch bei `--to`/`--cc`) beteiligt war
    (From, Reply-To, To oder Cc). Der Rest fehlt, z. B. eine Weiterleitung an die Spedition; eine unlesbare Kopfzeile zählt als
    nicht beteiligt. Nie dabei: Papierkorb, Entwürfe, Bcc. Ein Verlauf mit einer Sicherheitsmail ist wie bisher ganz gesperrt.
    Ab der ersten solchen fehlenden Nachricht geht eine spätere nur mit, wenn jede Zeile in ihrem Zitat aus den geteilten
    Nachrichten belegt ist; sonst fehlt sie auch (verändertes Zitat, Weiterleitung, Zitat aus einem anderen Gespräch). Das ist
    strenger als in der App: lieber eine Nachricht zu wenig als Internes beim Kunden. Geprüft wird nur Zitiertes
    („>“-Zeilen, Köpfe, alles unter einem Outlook-Kopf oder einer Weiterleitung), nicht, was jemand selbst geschrieben hat.
  - *Jede Nachricht einmal:* Ihr Zitat am Ende fällt weg, wenn es ganz in älteren Nachrichten steht; sonst bleibt es.
  - *Fremder Inhalt* geht nur als maskierter Klartext mit, ohne Bilder und Anhänge.
  - *Länge:* höchstens 100.000 Zeichen und so viel, wie die App von einem Entwurf liest (Klartext rund 200.000 Bytes mit dem
    eigenen Text). Dann fehlen die ältesten, mit Hinweis im Entwurf; eine zu lange neueste ist gekürzt, ebenso mit Hinweis.
    Füllt schon der eigene Text die Lesegrenze, kommt kein Verlauf mit (`zitatGrund`).
  - *Nur eine Nachricht im Verlauf:* ihr Zitat mit Formatierung wie seit v1.13.0 (nächster Punkt).
  - *Ausgabe:* `zitat: true/false`. `zitatHinweis` nennt, wie viele Nachrichten fehlen und warum, und beginnt mit
    „ACHTUNG“, wenn die beantwortete Mail selbst fehlt; im Entwurf steht das nur bei der Länge. Kennt ein Empfänger keine Nachricht des Verlaufs, entsteht der Entwurf ohne Verlauf (`zitat: false`, `zitatGrund`),
    ebenso, wenn nur der Bau scheitert. Ein Lesefehler bricht vor dem Schreiben ab (Exit 1).
- **Zitat einer einzelnen Mail (seit v1.13.0):** wie eine normale Gmail-Antwort. HTML-Entwurf: zwei `<br>`, dann
  `<div class="gmail_quote">` mit der Zeile „On <Date> <From> wrote:“ und einem `<blockquote class="gmail_quote">` mit dem
  HTML-Body der Mail (ohne HTML-Teil: ihr Klartext, escapt, mit `<br>`). Klartext-Entwurf: eine Leerzeile, „On … wrote:“,
  darunter jede Zeile mit „> “. Zitiert wird nur der Body (erster `text/plain`- bzw. `text/html`-Teil, Zeichensatz des Teils),
  nie ein Anhang. Das zitierte HTML ist fremder Inhalt und läuft durch `sanitizeHtml` (`src/mail/quote.js`): `script`, `style`,
  `head`, `iframe`, `object`, `embed`, `svg` u. a. fallen samt Inhalt weg, ebenso Kommentare, `on…`-Attribute, `srcdoc` und URLs
  mit `javascript:`, `vbscript:` oder `data:` (außer Bildern in `src`); jedes übrige Tag wird aus geprüften Teilen neu
  geschrieben und ausbalanciert (End-Tags ohne offenes Element fallen weg), `style` behält nur Farben, Schrift, Abstände,
  Ränder, `text-align` und Maße, eingebettete Bilder (`cid:`) werden zu ihrem alt-Text, ein gekürzter HTML-Teil endet
  mit „[…]“, HTML-Teile mit `Content-Disposition: attachment` werden nie zitiert.
- **Update (v1.21.0) für Aufrufer der Bibliothek:** `draftMail` mit `replyTo` hängt jetzt den ganzen Verlauf an, nicht nur die
  Ausgangsmail, und liest dafür den Verlauf statt der einen Mail mit `format=full` (eine Anfrage). Wer Antworten in der Größe
  begrenzt, etwa das Unraid-Werkzeug `mail_draft` (5 MB), bricht bei einem größeren Verlauf mit einem Lesefehler ab, nichts
  angelegt; `quote: false` geht dann noch. Text oder HTML ohne eigenes Zitat übergeben, sonst steht es doppelt da. Neu im Ergebnis:
  `zitatHinweis`; `zitat: false` mit `zitatGrund` gibt es jetzt auch, wenn ein Empfänger nichts vom Verlauf kennt.
- **Vertrag mit der Support-App:** `src/mail/support-quotes.js`, `support-text.js` und `history.js` bauen nach, was die App in
  `lib/quotes.mjs`, `lib/mail-text.mjs`, `lib/mailbox.mjs`, `lib/contact-form.mjs` und `lib/history-quote.mjs` tut. Ändert eine
  Seite das, die andere mitziehen. Die CI prüft gegen gespeicherte Ergebnisse der App (`test/fixtures/support-history.json`);
  gegen ihren Code prüft, wer beide Repos hat (`$T` ein Temp-Ordner mit `lib/` der App und in `node_modules` das `access-client`
  und `entities` aus ihrer `package.json`; `SUPPORT_APP_WRITE=1` schreibt die Ergebnisse neu):
  `SUPPORT_APP_DIR=$T node --test test/support-app-contract.test.mjs`.
- **Update (v1.13.0) für Aufrufer der Bibliothek:** Das Zitat ist auch in `draftMail` (`access-client/mail`) Standard,
  nicht nur im Befehl. Wer `draftMail` mit `replyTo` aufruft, etwa das Unraid-Werkzeug `mail_draft`, bekommt nach dem
  Update unten das Zitat der Ausgangsmail (ab v1.21.0 den ganzen Verlauf). Abschalten: `quote: false` übergeben.
- **Ein Entwurf je Verlauf (ab v1.14.0, Sascha 22.12.2026):** Liegt im Verlauf der Ausgangsmail schon ein Entwurf (nicht
  im Papierkorb), legt `--reply-to` keinen zweiten an: **Exit 3**, die JSON-Ausgabe nennt unter `vorhandeneEntwuerfe`
  jeden mit `nachrichtId`, Empfänger, Betreff und Datum. Geprüft wird nur dieser Verlauf, nicht andere Mails an dieselbe
  Adresse. Der ganze Verlauf geht dafür durch den Wächter: Enthält er irgendwo eine Sicherheitsmail, gibt es keinen
  Entwurf (Exit 1). Fehlt die Ausgangsmail in der Antwort, gilt sie als unvollständig (Exit 1, nichts angelegt).
  **Gleichzeitige Aufrufe:** Von der Prüfung bis nach dem Schreiben hält der Befehl eine Sperre je Postfach und Verlauf
  (`src/mail/thread-lock.js`, abstrakter Unix-Socket, nur Linux); ein zweiter Aufruf bricht sofort ab (Exit 1, nichts
  geschrieben). Der Kernel gibt sie mit dem Ende des Prozesses frei, es bleibt nichts zum Aufräumen. Sie gilt je Rechner
  bzw. je Container: Rufen zwei Rechner im selben Augenblick denselben Verlauf auf, können weiter zwei Entwürfe entstehen.
- **`--replace <nachrichten-id>` (ab v1.14.0):** ersetzt genau diesen Entwurf. Alles Folgende wird vor dem Schreiben
  geprüft; passt etwas nicht, ist nichts geändert (Exit 1):
  - Er liegt im Verlauf der Ausgangsmail (ohne `--reply-to`: siehe unten), trägt `DRAFT` und hat noch diese Nachrichten-ID.
  - Hat er Anhänge oder eingebettete Bilder und der Aufruf kein `--attach`: Abbruch mit den Namen, denn sie gingen verloren.
  - Weichen seine Empfänger ab: Abbruch, `abweichungen` in der Ausgabe nennt sie. Bewusst entscheiden: `--to`, `--cc`,
    `--cc ''` für ohne Kopie (Bibliothek: `to`, `cc`, `cc: []`). Für Bcc und einen anderen Absender als das Postfach (auch
    einen Alias) gibt es keinen Schalter; solche Entwürfe bearbeitet man in Gmail.
  - Die Ausgangsmail hat eine verwertbare `Message-ID` und der Betreff ist ihrer (bis auf „Re:“, „AW:“, „Antw:“); sonst
    fiele der Entwurf aus dem Verlauf. Ohne `--replace` prüft `--reply-to` das wie bisher nicht: Der neue Entwurf kann
    dann in einem eigenen Verlauf landen.
  - Die alte Fassung ist vollständig gesichert (`~/.local/state/access-mail/draft-backup/…eml`, Datei 600, nie in einem
    Git-Repo). Einen fehlenden Ordner legt der Befehl mit 700 an, einen vorhandenen lässt er, wie er ist, und lehnt ihn ab,
    wenn andere darin schreiben dürfen. Kaputtes base64url oder erkennbar abgeschnittenes MIME zählt nicht als Sicherung.
    Die Sicherungen enthalten Kundeninhalte und werden nicht automatisch gelöscht.
  - Direkt vor dem Schreiben liest er den Entwurf noch einmal und vergleicht ID, Verlauf und Inhalt mit der Sicherung.
    **Restlücke:** Zwischen diesem Lesen und dem Schreiben liegt ein Augenblick, in dem ein Mensch speichern kann; diese
    Änderung würde überschrieben und steht nicht in der Sicherung. Die Gmail-API bietet bei `drafts.update` keine
    Vorbedingung, eine Garantie gibt es also nicht.

  Danach die Gegenprobe: Im Verlauf liegt genau dieser eine Entwurf, und Betreff, Empfänger, Text und Zahl der Anhänge sind
  die neuen (dass die Nachrichten-ID bei jeder Änderung wechselt, ist beobachtet, aber von Google nicht zugesichert). Nur
  dann Exit 0 mit `ersetzt` (samt Pfad `sicherung`) und `gegenprobe`. Nicht bestanden, nicht lesbar oder die Antwort auf das
  Schreiben unklar: **Exit 1** mit dem Pfad der Sicherung und „NICHT wiederholen, erst im Postfach nachsehen“.
- **`--replace` ohne `--reply-to` (ab v1.14.1):** für einen Entwurf, der eine neue Mail ist, also keine Ausgangsmail hat.
  `--to` und `--subject` sind Pflicht (sonst Exit 2 vor jedem Netzzugriff), zitiert wird nichts, der Betreff darf sich
  ändern. Den Verlauf liest der Befehl aus dem alten Entwurf. Liegt darin irgendeine andere Nachricht (empfangen, gesendet,
  ein zweiter Entwurf, auch im Papierkorb), ist nichts geändert (Exit 1), und die Meldung nennt ihre IDs: Für eine Antwort
  gehört `--reply-to` dazu. Ebenso, wenn der Entwurf wie eine Antwort aussieht (Antwort-Kopfzeilen, Betreff mit Re/Aw,
  Zitat). Alle übrigen Prüfungen, die Sperre, die Sicherung und die Gegenprobe gelten wie oben.
  **Verlauf:** Am echten Gmail blieb ein alleinstehender Entwurf beim Ersetzen in seinem Verlauf (ein Lauf, 22.12.2026);
  zugesichert ist das nicht. Nennt die Antwort dieselbe Entwurfs-ID, aber einen anderen Verlauf, läuft die Gegenprobe dort, und
  zusätzlich darf die alte Nachricht nicht mehr als Entwurf daliegen (`gegenprobe.alterEntwurfWeg`); `verlauf` in der
  Ausgabe ist dann der neue. Mit `--reply-to` bleibt ein anderer Verlauf ein Fehler. Bibliothek: `replace` ohne `replyTo`.
- **Update (v1.14.0) für Aufrufer der Bibliothek:** `draftMail` mit `replyTo` wirft jetzt `DraftExistsError`
  (`entwuerfe`), wenn im Verlauf schon ein Entwurf liegt, etwa im Unraid-Werkzeug `mail_draft`. Ersetzen: `replace`
  (optional `backupDir`); dann wirft es auch `ReplaceMismatchError` (`abweichungen`, nichts geändert) und
  `ReplaceUnverifiedError` (`ersetzt.sicherung`, nicht wiederholen). `updateCheckedDraft` verlangt `previousRaw`, die gesicherte
  Fassung. Der Befehl kennt dafür Exit 3; wer jeden Exit ≠ 0 als „evtl. angelegt“ wertet, sollte ihn
  eigens behandeln (nichts angelegt, vorhandener Entwurf in der Ausgabe).
- **`draft-delete` (ab v1.15.0, Sascha 22.12.2026):** löscht ausdrücklich genannte Entwürfe **eines** Postfachs, höchstens
  5 je Aufruf, keiner doppelt. Gesendete und empfangene Nachrichten lehnt er ab. Gmail löscht sofort und endgültig, ohne
  Papierkorb. Eine Rückfrage braucht es dafür nicht (Sascha 22.12.2026): Der Guard lässt genau die Form von `loeschbefehl`
  durch (company-docs #348), bei jeder anderen fragt er. Weil eine Rückfrage nur 512 Zeichen zeigt, darf der ganze Befehl
  nicht länger sein (sonst Exit 2, weniger Entwürfe je Aufruf); fünf Entwürfe unserer Postfächer passen hinein.
  - **Probelauf** (ohne `--delete`): schreibt nichts, zeigt je Entwurf Empfänger, Betreff (beides aus
    demselben Rohinhalt wie der Abdruck) und `geaendert` (Gmails `internalDate` dieser Fassung) und gibt als
    Letztes `loeschbefehl` aus, nur wenn alle Entwürfe die Prüfung bestehen und er höchstens 512 Zeichen hat.
  - **`--delete`** gilt nur genau in der Form von `loeschbefehl`: volle Adresse, jeder Entwurf ausgeschrieben, nichts aus
    Datei, stdin oder Umgebung, kein „alle“. So steht im Befehl selbst, was gelöscht wird.
  - **Stand** `<Entwurfs-ID>@<Nachrichten-ID>.<Abdruck>`: Der Abdruck sind die ersten 12 Hex-Zeichen des SHA-256 über den
    ganzen Entwurf. Die Nachrichten-ID allein reicht nicht: Das API-Schema sichert nicht zu, dass sie immer wechselt.
  - **Ablauf:** Erst alle prüfen und alle sichern (`~/.local/state/access-mail/draft-backup/`, wie bei `--replace`). Ist einer
    geändert, gesendet, verschwunden, nicht lesbar oder nicht sicherbar, wird **keiner** gelöscht (Exit 4). Dann je Entwurf
    direkt vor dem Löschen noch einmal prüfen; bei Abweichung oder Absage Schluss, der Rest bleibt. Fehlt dabei auch nur
    einer der noch ausstehenden Entwürfe in der neu gelesenen Liste, wird nichts (weiter) gelöscht.
  - **Sicherung ohne Löschung:** Sie wird nur entfernt, wenn eine neue Lesung den Entwurf unverändert zeigt. Ist er inzwischen
    geändert, gesendet, weg oder nicht lesbar, bleibt sie liegen, und die Ausgabe nennt sie unter `sicherung`.
  - **Restlücke:** Zwischen dieser letzten Prüfung und dem Löschen liegt ein kurzer Moment. Wer den Entwurf genau dann in
    Gmail ändert, verliert die Änderung, sie steht auch nicht in der Sicherung. `drafts.delete` kennt keine Vorbedingung.
    Die Sperre je Verlauf schützt nur vor weiteren `access-mail`-Aufrufen auf demselben Rechner.
  - **Unklarer Ausgang** (5xx, Abbruch, Weiterleitung, 421 auch mit Fehler-JSON, Antwort nicht von Gmail): kein zweites Löschen, nur nachlesen.
    Meldet Gmail selbst, dass es den Entwurf nicht gibt (JSON 404 `notFound`), gilt er als gelöscht und es geht weiter; steht
    er noch da oder ist das nicht lesbar (auch eine 404-Seite in HTML), ist er `unklar` und der Lauf endet.
  - Danach Gegenprobe je Verlauf: gelöschte weg, alle übrigen Nachrichten noch da. Eine neue Mail ist kein Fehler.
  - **Exit:** 0 = alle gelöscht und Gegenprobe bestanden bzw. Probelauf bestanden; **4 = sicher keiner gelöscht** (auch
    Probelauf mit Mangel); 2 = Aufruf falsch, nichts gelöscht; 1 = alles andere, etwa teilweise gelöscht oder unklar: nicht
    wiederholen, im Postfach nachsehen. Ein Fehler vor der Prüfung (Konfiguration, Postfach nicht erlaubt) ist auch Exit 1.
    Die Ausgabe nennt je Entwurf `status` (gelöscht, nicht gelöscht, unklar), `grund` und `sicherung`.
  - Die Sicherungen enthalten Kundeninhalte und werden nicht automatisch gelöscht.
- **Senden ist nicht erreichbar:** Es gibt nur `draft` und `draft-delete`; die Schreibwege sind `createCheckedDraft` →
  `drafts`, `updateCheckedDraft` und `deleteCheckedDraft` → `drafts/<id>` (Versand-Pfade sind gesperrt).
  `test/access-mail.test.mjs` probiert Unterbefehle, Optionen und Pfad-Tricks durch und hält fest, dass nur
  `drafts.create`, `drafts.update` und `drafts.delete` erreicht werden. Entwürfe sind Kommunikationsinhalte: Senden macht ein
  Mensch in Gmail.
- `--body-file` und `--attach` nur aus den `downloadDirs` (aufgelöster Pfad), damit kein Schlüssel und keine Repo-Datei
  in einen Entwurf gerät; Anhänge höchstens 10, zusammen 15 MB. Bei 5xx oder Abbruch kein zweiter Versuch.
- **Exit-Vertrag von `draft` (S360 „Exit 2 nur vor dem einzigen schreibenden Aufruf“):** 0 = Entwurf angelegt bzw. ersetzt
  (Ersetzen: Gegenprobe bestanden); **3 = im
  Verlauf liegt schon ein Entwurf, sicher nichts angelegt** (ab v1.14.0); **2 = Aufruf
  falsch, sicher nichts angelegt**: jeder Aufruffehler (Argumente, Pflichtfelder, Adressen, Mail-ID, „Ausgangsmail ohne
  Absender“ nach dem Lesen der Ausgangsmail) fällt, bevor `drafts.create` bzw. `drafts.update` läuft; 1 = alles andere.
  `run()` merkt sich direkt vor dem Absenden, dass geschrieben wird (`watchDraftWrites` in `src/gmail.js`, auch über den
  Mail-Entwurfsdienst). Danach ist **jeder** Fehler Exit 1 mit „NICHT wiederholen“ und ohne Aufrufhilfe, egal was ihn
  wirft (S361), auch bei 4xx (Gmail oder der Dienst hat abgelehnt, der Grund steht dahinter) und wenn beim Ersetzen die Gegenprobe nicht
  besteht. Exit 1 heißt nie „sicher nichts angelegt“; Abnehmer werten es als „evtl. angelegt“ (Ausnahme: `abweichungen` als Feld
  der JSON-Ausgabe, dann ist nichts geändert). Eine neue Prüfung gehört trotzdem vor `createCheckedDraft` bzw. `updateCheckedDraft`:
  Dahinter hält der Merker nur den Exit-Code des Befehls richtig, die Bibliothek `draftMail` würfe weiter `usage`.
  `test/access-mail.test.mjs` hält das fest: Tests „S360: …“ am Verhalten und an der Reihenfolge im Code, Tests „S361: …“
  mit Fehlern aus Helfern nach dem Absenden. Der Strukturtest aus S360 sieht nur den Code direkt hinter dem Aufruf, nicht
  in die Helfer; für den Befehl deckt das der Merker ab, für `draftMail` nicht.

## Sperr-Label einrichten: `scripts/security-label.mjs` (ab v1.3.0)

Legt in jedem Postfach das Sperr-Label (`gmailBlockedLabel`) und die Filter aus `src/security-mail.js` an (Betreff auf
mehrere Filter verteilt, ab v1.5.1, dazu ein Absender-Filter) (Aktion
nur „Label anwenden“). Dry-Run ist Standard, `--apply` legt nur Fehlendes an, gelöscht und geändert wird dabei nie (Löschen nur über `--remove-old`, unten); der
Vorher-Stand und die neuen IDs landen in `~/.local/state/access-client/security-label-<zeit>.json`, `--rollback <datei>`
zeigt sie für das Entfernen von Hand. Braucht in der Delegierung zusätzlich `gmail.labels` und `gmail.settings.basic`.
Neues Postfach: `--mailbox <adresse>`.

**Alte Betreff-Filter entfernen (ab v1.5.2):** Jede neue Liste legt neue Filter an, die alten bleiben. `--remove-old
<stand-datei>` (Dry-Run ist Standard, `--apply` löscht) nimmt aus dem Vorher-Stand eines `--apply`-Laufs genau die reinen
Betreff-Sperrfilter früherer Listen (nur `subject:("password reset" …)`, Aktion nur das Sperr-Label, nicht die aktuellen),
löscht nur, wenn sie unverändert im Postfach stehen und alle aktuellen Filter mit demselben Label da sind, und sichert
jeden Filter vorher nach `~/.local/state/access-client/security-label-removed-<zeit>.json` (600). Rückweg:
`--restore <diese-datei> --apply` legt sie wieder an. Löschen ist eine feste Grenze: `--apply` nur mit Freigabe des
Inhabers. Braucht nur `gmail.settings.basic`.

## Mail-Wächter: `mail-guard` (ab v1.4.0)

Prüft je Postfach, was der Generalschlüssel (delegiertes Dienstkonto auf alle Postfächer) anrichten könnte und was die
Filter für Sicherheitsmails übersehen (S114, Sascha 23.11.2026). Gedacht als nächtlicher Job im Container `mail-jobs`
(Shopify `config/mail-jobs.json`); Gmail nur lesend (`gmail.readonly`), einziger Schreibweg ist die ntfy-Meldung.

```
mail-guard check   [--mailbox <adresse>]… [--key <datei>] [--label <name>] [--state-dir <ordner>] [--ntfy-env <VARIABLE>] [--days <n>] [--learn-days <n>] [--dry-run]
mail-guard propose [--mailbox <adresse>]… [--key <datei>] [--label <name>] [--days <n>]
mail-guard accept  --mailbox <adresse> --fingerprint "<abdruck>" [--state-dir <ordner>]
```

1. **Einstellungen** gegen den gesicherten Stand: Filter, Weiterleitungsadressen, automatische Weiterleitung,
   Delegierungen, IMAP, POP (neu/entfernt, einmal gemeldet); dazu jede Nacht, ob Sperr-Label und beide
   Sicherheitsfilter noch da sind. Der Zustand speichert nur Hashes und Kurztexte (Ziel-Domain), keine Kriterien.
   Bei Weiterleitungen meldet er nur, was Mails nach außen bringen kann: eine neue Weiterleitungsadresse, eine
   eingeschaltete oder umgestellte automatische Weiterleitung, einen neuen Filter (ab v1.5.0). Still bleiben
   Entfernen, Ausschalten und ein Statuswechsel einer bekannten Adresse (S123, Board A789 b, A793 a).
   Abwesenheitsnotiz (ab v1.5.0, Board A800 a): Alarm, wenn sie eingeschaltet oder ihr Text geändert wird; gespeichert
   nur ein Hash und der maskierte Betreff. Senden-als und Reply-To: Alarm bei neuer Absender-Adresse oder neuer bzw.
   geänderter Antwortadresse. Dafür gibt es genau eine Leseausnahme zur Versand-Sperre (`readAbsender`: GET fest
   verdrahtet auf die Absender-Liste, Unterpfade und andere Methoden bleiben gesperrt; A800 a).
2. **Gesendete** mit unbekanntem Client-Fingerabdruck (User-Agent/X-Mailer ohne Version, Host der Message-ID, Form der
   MIME-Grenze). Gmail kennzeichnet API-Versand nicht, und das Audit-Log ist mit `gmail.readonly` nicht lesbar; der
   Aufbau der Mail unterscheidet Saschas Clients von einem Skript. Grenze: Nachgebaute Merkmale fallen nicht auf.
   Unbekannte Abdrücke werden nie gelernt, jede solche Mail meldet; ein neuer eigener Client: `mail-guard accept`.
3. **2FA, Codes, Passwort-Links ohne Sperr-Label:** `security-list` = Merkmal der Liste trifft, Filter griff nicht;
   `security` = Kandidat (unbekannter Absender). Gelesen werden nur From und Subject (`format=metadata`), nie der Text.
   Spam und Papierkorb nicht (dort wirken Filter nicht; Phishing mit Sicherheits-Betreff wäre jede Nacht ein Fehlalarm).

- **Erster Lauf** je Postfach legt den Grundstand an (Einstellungen, Abdrücke der Gesendeten der letzten 60 Tage), meldet
  nur Fehlendes beim Sperr-Label und 2FA-Mails der letzten 2 Tage, und listet im Log, was er übernimmt (`gelernt …`, ⚠ bei
  Weiterleitungen, Delegierungen und einteiligen Mails ohne Client). Daran wird die Probe geprüft. Danach je Lauf das
  Fenster seit dem letzten Lauf, in Zeitscheiben (Tag, bei mehr als 1000 Treffern bis zur Stunde halbiert).
- **Meldung** (ntfy, URL aus `--ntfy-env`, Standard `MAIL_GUARD_NTFY_URL`): Postfach, Domain, Datum, Betreff gekürzt
  (32 Zeichen, Ziffernfolgen ab 4 maskiert), höchstens 15 Zeilen; Priorität 4 bei Einstellungen, Gesendeten und
  Filterlücken, 3 bei reinen 2FA-Kandidaten. Ohne Befund keine Meldung.
- **Zustand** in `--state-dir` (Standard `~/.local/state/access-client/mail-guard/`), je Postfach eine Datei mit Rechten
  600, gespeichert erst, wenn die Meldung angekommen ist.
- **Merkmal-Liste ergänzen:** `propose --days 90` zeigt Kandidaten je Domain (Muster, maskierte Betreffe), schreibt
  nichts. Die Liste wird per PR in `src/security-mail.js` erweitert, danach `scripts/security-label.mjs --apply` (nach
  Freigabe); der Wächter ergänzt keine Filter.
- **Nichts geht still verloren:** Das Prüffenster reicht immer bis zum letzten gespeicherten Lauf zurück (nicht gekappt).
  Ein fehlendes Sperr-Label oder ein nicht lesbares Postfach steht als Befund in der Meldung, der Stand dieses Postfachs
  bleibt. Mehr als 1000 Treffer in einer Stunde (Mail-Bombing) meldet er laut; der Rest dieser Stunde bleibt ungeprüft.
  Reihenfolge der Meldung: Einstellungen, Einrichtung, Ausfälle (nie gekürzt), dann Gesendete, Filterlücken, Kandidaten;
  das Log bekommt alle Zeilen.
- **Grenzen:** nachgebaute Client-Merkmale; eine gesendete Mail, die selbst das Sperr-Label trägt (Kopie an sich selbst
  mit Sicherheits-Betreff); Signaturen und Anzeigenamen überwacht er nicht.
- Exit: 0 ok · 1 Meldung nicht zugestellt oder Aufruf falsch (Zustand bleibt) · 3 ein Postfach nicht (vollständig) geprüft.

## Mail-Entwurfsdienst: `mail-draft-service` (ab v1.17.0)

S560 („Mail-Entwurfsdienst ohne Senden“, Board F754 b, Sascha 22.12.2026): Den Schlüssel des Mail-Dienstkontos hält nur
noch ein Dienst unter eigenem Linux-Nutzer; Aufrufer sprechen ihn über einen lokalen Unix-Socket an. Er kann lesen (mit
der Sperre für Sicherheitsmails, im Dienst geprüft) und Entwürfe anlegen, ersetzen und löschen. Senden, Einfügen,
Importieren, Label-Änderungen an Mails, Papierkorb, Filter, Weiterleitungen, Absender-Adressen, Delegierungen,
Einstellungen, watch, Batch und Upload gibt es dort nicht, auch nicht auf wörtliche Anfrage.

- **Aufrufer:** `ACCESS_MAIL_SERVICE=<absoluter Pfad des Sockets>` setzen, sonst nichts. Dann gibt `getDelegatedToken`
  für reine Gmail-Scopes den Platzhalter `MAIL_SERVICE_TOKEN` zurück, **ohne den Schlüssel zu lesen**, und `gmailGet`,
  `gmailPost`, `createCheckedDraft`, `updateCheckedDraft`, `deleteCheckedDraft` usw. schicken jeden Aufruf mit diesem
  Platzhalter an den Dienst. `access-read mail …`, `access-mail …` und jede Hülle, die
  `access-client/gmail` mit `getDelegatedToken` nutzt, laufen damit ohne Änderung über den Dienst. Drive, Sheets und
  Kalender bleiben beim eigenen Schlüssel. Fehlt der Dienst, scheitert der Aufruf (kein Rückfall auf Google direkt).
  Wer Gmail mit eigenem `fetch` und Token aufruft, bekommt von Google 401 und muss auf die Hülle umgestellt werden.
  `X-Caller` (Skriptname oder `ACCESS_MAIL_CALLER`) steht im Protokoll, ungeprüft.
- **Wege im Dienst** (`src/mail-service/server.js`): `GET` profile, labels, history, messages (Suche, der Dienst hängt
  den Ausschluss selbst an), messages/<id>, messages/<id>/attachments/<id>, threads/<id> durch `gmailGet`; `GET drafts`
  (nur IDs, `fields` setzt der Dienst), `GET drafts/<id>` (`format` raw oder minimal); `POST drafts`, `PUT drafts/<id>`
  (Rumpf genau `{ message: { raw, threadId? } }`, bei PUT dazu `id`); `DELETE drafts/<id>` und `PUT drafts/<id>`
  (Ersetzen überschreibt unwiederbringlich, zählt deshalb mit) zusammen höchstens
  `draftDeletes.perMinute` (1–5, Standard 5, Sascha 22.12.: höchstens 5 je Aufruf) je Socket und Minute und `perDay`
  (höchstens und Standard 50) je Tag, darüber 429; mit `StateDirectory=` der Unit übersteht der Zähler einen Neustart
  (`draft-deletes.json`, unlesbar heißt: nichts gelöscht). Nur Postfächer der konfigurierten Domains, nie `me`. Token je Anfrage mit genau
  einem Scope (Lesen `gmail.readonly`, Entwürfe `gmail.compose`); der Authorization-Kopf des Aufrufers zählt nicht.
- **Protokoll:** je Anfrage eine JSON-Zeile auf stdout (journald): Zeit, Socket, Aufrufer, Methode, Weg (IDs als
  `<id>`), Postfach, Status, Dauer; bei 3xx oder 421 von Gmail dazu `gmailStatus`. Kein Inhalt, kein Suchtext, keine Empfänger.
- **Start** (`src/mail-service/main.js`): Sockets per systemd-Socket-Aktivierung (je Aufrufergruppe eine `.socket`-Unit
  mit `FileDescriptorName=`, `SocketGroup=`, `SocketMode=0660`); Schlüssel nur aus `$CREDENTIALS_DIRECTORY`
  (`LoadCredential=`): `sa-key` oder `op-token` plus `MAIL_SERVICE_KEY_OP=<tresor>/<eintrag>` (Dokument, gelesen beim
  Start). Konfiguration `MAIL_SERVICE_CONFIG` (Standard `/etc/mail-draft-service/config.json`):
  `{ "domains": [...], "blockedLabel": "agent-no-read", "requireLabel": true, "blockSecurityContent": true,
  "draftDeletes": { "perMinute": 5, "perDay": 50 } }`. Startet nicht, wenn er selbst `ACCESS_MAIL_SERVICE` sieht.
  Units und Einrichtung: Repo Unraid, Ordner `mail-draft-service/`.
- **Fehler** kommen in Gmails Form zurück, dazu was der Dienst geprüft hat (`error.mailService`: `blocked`, `code`,
  `scope`); der Client macht daraus wieder `GmailBlockedError` bzw. `notFound` wie ohne Dienst.
- **Gmail antwortet dem Dienst mit 3xx oder 421 (S569):** Der Dienst antwortet mit 502 und nennt den Status in der Meldung und in
  `error.mailService.gmailStatus`, nie Gmails Text, Zieladresse, Token oder Mailinhalt. Beim Schreiben ist der Ausgang unklar:
  `access-mail` meldet „API 502 (Gmail antwortete dem Mail-Entwurfsdienst mit 307); Entwurf evtl. angelegt …, NICHT
  wiederholen“, Exit 1. Beim Lesen folgt `fetch` einer Weiterleitung und
  wiederholt bei 421 selbst (dort harmlos): 502 kommt nur, wenn auch die letzte Antwort 3xx oder 421 ist.
- **Dienst bekommt keine ganze Antwort von Gmail (S573):** Bricht die Verbindung ab, antwortet er mit 502 („Verbindung zu Gmail
  abgebrochen“), nach der Zeitgrenze mit 504 („Gmail antwortet nicht rechtzeitig“), beim Schreiben mit „Entwurf evtl. angelegt
  (ersetzt, gelöscht), nicht wiederholen“, beim Lesen mit „nichts gelesen“; feste Texte, der Grund im Einzelnen fehlt.
  War die Schreibanfrage schon abgesendet, meldet `access-mail` „API 502“ bzw. „API 504; Entwurf evtl. …, NICHT wiederholen“ mit
  Exit 1 (`draft-delete` liest nach der unklaren Antwort nach: Exit 0, wenn der Entwurf nachweislich weg ist). Scheitert nur das Lesen davor, ist nichts
  geschrieben und es gelten die normalen Exit-Codes, bei `draft-delete` Exit 4, solange keiner gelöscht ist. Beim Schreiben haben Client und Dienst dieselbe
  Zeitgrenze (30 s) und der Client zählt früher los: Meist bricht er zuerst ab („Verbindung abgebrochen …, NICHT wiederholen“, gleiche
  Exit-Codes), dann steht 504 nur im Protokoll. Ein Fehler beim Token-Abruf bleibt 500 „interner Fehler“.
- **Node-Version:** Die Unit startet `/usr/bin/node`, das Paket `nodejs` von Ubuntu 26.04 (Stand 27.12.2026: 22.22.1), nicht das
  Node 24 der Agenten. Der CI-Job `service-node` nimmt dasselbe Paket. Vor einem Wechsel auf eine andere Node-Version oder
  Ubuntu-Ausgabe zuerst `.github/workflows/test.yml` anpassen und grün sehen.
- **Nicht über den Dienst:** `mail-guard` (liest Filter, Weiterleitungen und Delegierungen; bricht mit
  `ACCESS_MAIL_SERVICE` vor jeder Anfrage ab), `createDraft` (Postfach `me`), `gmail-setup` und
  `scripts/security-label.mjs` (Filter, Labels, Einstellungen) bekommen dort 403; sie laufen nur noch dort, wo der Schlüssel liegt (Einrichtung, Unraid `mail-draft-service/README.md`).
  `readPortalCodeMails` (Code-Mails trotz Sperre) gibt es über den Dienst nicht.
- `GET drafts/<id>?format=raw` prüft die Nachricht des Entwurfs vorher wie `messages/<id>` (Label und Merkmale).
  Lesewege reichen weitere Abfrageparameter an Google durch (nur mit `gmail.readonly`-Token; Fable S560 Hinweis, offen).
- **Bewusst so gelassen** (Codex S560 H1, H4, H5): Client und Dienst prüfen beide mit dem Wächter (mehr Google-Abrufe
  je Lesen, dafür kein Weg am Dienst vorbei); der Client wartet beim Schreiben 30 s, Token-Abruf mit Wiederholung im
  Dienst kann länger dauern (dann meldet der Client „unklar, nicht wiederholen“ wie bei einem Abbruch); der Label-Cache
  hält je Token einen Eintrag (ein neuer Token je Stunde und Postfach).

## Änderungen gegenüber der Herkunft

- `gmail`: Sperr-Label und Text der Versand-Sperre kommen über `configureGmailGuard` vom Aufrufer (vorher feste
  Konfigurationsdatei im Repo); ohne Label liest kein Inhaltspfad. `BLOCKED_LABEL`, `SEND_BLOCKED` und
  `CODE_MAIL_SENDERS` exportiert das Paket nicht mehr (die Hülle des Aufrufers tut es); neu `SEND_BLOCKED_DEFAULT`,
  `gmailGuardConfig()`.
- `gmail`: `readPortalCodeMails` verlangt `codeMailSenders` als Pflichtparameter.
- neu (v1.21.0) `access-mail draft --reply-to` und `draftMail`: ganzer Verlauf unter der Antwort im Aufbau der Support-App, nur was
  jeder Empfänger kennt; `zitatHinweis` (S578, Sascha 27.12.2026, Thema 139)
- behoben (v1.20.1) Entwürfe, deren Entwurfs-ID die Form `s:<Ziffern>` hat, lassen sich löschen und ersetzen, auch über den
  Mail-Entwurfsdienst (Client und Dienst brauchen beide diese Version). Vorher meldete `findDraft` fälschlich „anderer Verlauf“.
  Eine Entwurfs-ID in unbekannter Form hat jetzt eine eigene Meldung; Nachrichten- und Verlaufs-IDs unverändert streng (S582)
- neu (v1.20.0) `access-read drive quota`: Limit, Belegung und freier Platz bei Google, nur lesend (H480 a)
- neu (v1.19.0) Löschen: 421 heißt immer „evtl. gelöscht“, auch mit Fehler-JSON; Mail-Entwurfsdienst: Verbindungsabbruch zu
  Gmail als 502, Zeitgrenze als 504 statt „interner Fehler“ (S573)
- neu (v1.19.0) Mail-Entwurfsdienst: 3xx und 421 von Gmail als 502 mit dem Status statt „interner Fehler“, beim Löschen statt
  der rohen Antwort; `access-mail` nennt den Status (S569)
- neu (v1.18.0) `access-mail draft`: nach dem Absenden immer Exit 1 mit „NICHT wiederholen“, Exit 2 und 3 nur davor (S361);
  Entwürfe gehen mit genau einer Anfrage raus, auch bei 307, 308 und 421 (S566)
- neu (v1.17.0) Mail-Entwurfsdienst `mail-draft-service` und Client `access-client/mail-service` (S560); `getDelegatedToken` mit `ACCESS_MAIL_SERVICE` für Gmail-Scopes nur noch Platzhalter (abschaltbar nur im Dienst: `viaMailService: false`); neu `serviceDraftsGet`, `serviceDraftDelete` in `gmail` (nur für den Dienst).
- `gmail`: neu `createCheckedDraft` (s. o.; lehnt Zeilenumbrüche in `to`, `subject`, `cc` ab). `createDraft` bleibt
  unverändert.
- `gmail`: Der Prüfabruf (`format=minimal`) vor jedem Inhaltsabruf läuft immer, auch wenn das Sperr-Label fehlt (ein
  Abruf mehr in diesem Ausnahmefall). Trägt eine Mail eine Label-ID, die der Cache nicht kennt, wird der Label-Stand
  einmal frisch geholt (Sperr-Label gelöscht und neu angelegt); danach ist die ID gemerkt.
- `gmail`: Netzfehler nennen nur noch Code bzw. Name, nie die Meldung von `fetch` (sie kann den Authorization-Kopf
  enthalten). `messageText` liefert zusätzlich `truncated`.
- `google-auth`: Antworten des Token-Endpunkts mit festen Fehlertexten (nie Parser- oder Rohtext); eine 200-Antwort
  ohne gültiges `access_token` wirft, statt `undefined` zu liefern. `getDelegatedToken` nimmt optional
  `allowedScopes` (gemessen an der Token-Antwort, sonst per tokeninfo); neu `grantedScopesOf`, `assertScopesWithin`.
- `op-vault`: das Präfix der zweiten Schreibweise ist Parameter (`schreibweisen(name, { prefix })`,
  `tresorSuche({ vaultGet, prefix })`); ohne Präfix gibt es nur die konfigurierte Schreibweise.
- neu (v1.16.0) `link` in der Ausgabe von `access-mail draft` öffnet genau den Entwurf, wenn das Postfach in
  `draft-links.json` steht; Bibliothek: `draftMail` mit `draftLinks` (S544, Sascha 22.12.2026). Feldname und Ausgabe
  ohne Eintrag bleiben gleich.
- neu (v1.15.0) `access-mail draft-delete`: genannte Entwürfe löschen, Probelauf mit fertigem Löschbefehl, Exit 4;
  `deleteCheckedDraft`, `checkedDraftId`, `draftExists`, `draftUnchanged`, `GmailReadError.notFound` (Sascha 22.12.2026, Thema 139).
- neu (v1.14.1) `access-mail draft --replace` ohne `--reply-to` für einen Entwurf, der eine neue Mail ist und allein in
  seinem Verlauf liegt; `updateCheckedDraft` mit `standaloneThreadId` und `beforeCheck` (Nina 22.12.2026). Was wie eine
  Antwort aussieht (Antwort-Kopfzeilen, Betreff mit Re/Aw, Zitat), bleibt unverändert und wird in Gmail bearbeitet.
- neu (v1.14.0) ein Entwurf je Verlauf: `access-mail draft --replace`, Exit 3, `updateCheckedDraft`, `resolveDraftId`;
  Sperre je Verlauf (`thread-lock.js`); die Ausgabe nennt zusätzlich `nachrichtId` (Sascha 22.12.2026, Thema 139).
- gehärtet (v1.11.0) `access-mail draft` / `draftMail` (S245 „Mail-Adressprüfung härten“): ein Anzeigename, der nur
  die Adresse selbst enthält (`'x@y' <x@y>`, `"Florian (florian@x)" <florian@x>`, auch `"x@y" <x@y>`), wird auf die
  nackte Adresse reduziert statt abgelehnt; ebenso ein Name mit Encoded-Word (`=?…?=`, Mailprogramme zeigen ihn
  dekodiert; die Gmail-API liefert Kopfzeilen schon dekodiert), und ein Name mit ausgeglichenem RFC-Kommentar
  (`Müller (Firma) <m@x>`). Neu gesperrt: Homoglyph-`@` wie `＠` (U+FF20); offene oder verschachtelte Klammern und
  Klammern im Adressteil (z. B. `(a <kunde@x>, b) <angreifer@y>`, nach RFC ein einziger Empfänger `angreifer@y`);
  `, ; : [ ]` und Encoded-Word im Adressteil; `,`/`;` außerhalb von Anführungszeichen auch in Array-Einträgen;
  Steuer- und Bidi-Zeichen (außer Tab); Einträge über 500 Zeichen; Zeilenumbruch auch am Rand. `an` im Ergebnis und
  der Entwurf tragen die geprüfte Form; die Liste geht als Array an `createCheckedDraft`; ein `to` ohne Adresse
  (`,`) legt keinen Entwurf an.
- behoben (v1.10.2) `access-mail draft` / `draftMail` (S244 „Antwortadresse mit Adresse im Namen“): eine Adresse wie
  `"kunde@firma.example" <kunde@firma.example>` wird angenommen; ein `@` im Anzeigenamen bleibt gesperrt, außer der Name
  (ohne Anführungszeichen, ASCII-Groß/klein egal) ist genau die Adresse in `<>` und eine schlichte ASCII-Adresse
  (Schutz aus S112 N2 bleibt). Neu gesperrt: Backslash in Adressen (`\"` täuschte sonst einen anderen Empfänger vor).
- schneller (v1.10.1) `access-read mail <konto> search` holt die Metadaten der Treffer mit bis zu 8 gleichzeitigen
  Abrufen (`SEARCH_CONCURRENCY`, access-client#16); vorher seriell, 50 Treffer rund 19 s. Ausgabe, Reihenfolge, Zähler
  `ausgeblendet` und Abbruch beim ersten echten Fehler unverändert.
- neu (v1.10.0) `sheets.getSheetMeta(spreadsheetId, title)`: liest Eigenschaften (inkl. `gridProperties`) und
  Schutzbereiche eines Tabs, nur lesend; für Umbauten, die alten Schutz per `deleteProtectedRange` ersetzen.
- neu (v1.9.0) Lesepfad `history` im Gmail-Wächter (S43 „access-client: Lesepfad history im Wächter“), nur IDs mit
  erzwungenem `fields` (`HISTORY_FIELDS`); `GmailReadError.code` mit `GMAIL_PATH_NOT_ALLOWED`,
  `GMAIL_PARAM_NOT_ALLOWED` und `GMAIL_HISTORY_INVALID`. Bisherige Sperren und Fehlertexte unverändert.
- neu (v1.8.0) Dienstkonto-Schlüssel als Wert (S40 „Google-Schlüssel ohne Datei“): `parseServiceAccountKey`, `key`
  in `getDelegatedToken` und `getServiceAccountToken`, `GOOGLE_SERVICE_ACCOUNT_KEY` in `getAccessToken`; in `op-read`
  `opDocumentGet`. Pfade und `GOOGLE_SERVICE_ACCOUNT_FILE` unverändert.
- neu (v1.6.0) `access-read access [--check]` (Diagnose der Zugänge, S110 (Diagnose Konten und Scopes)) und in `op-read` `opVaultList`, `opWhoami`.
- v1.7.0: `access-read access --check` prüft gleichzeitig mit Gesamtzeitlimit 30 s und zeigt den Namen des Service
  Accounts (`opSelf`) (S146 (access-read access: schneller und Register-Lücken)).
- neu (v1.5.2) `--remove-old`/`--restore` in `scripts/security-label.mjs` (`gmail-filter-cleanup`).
- neu (v1.5.1) `scripts/read-token.mjs` mit `token-setup` (README „Tokens erzeugen“); Merkmal „two-step“ nur noch als
  „two-step authentication“ (S137: „Two-step distillation“ war gesperrt); dazu „two-step verification“, „two-step login“,
  „zweistufige Authentifizierung“, „vérifier votre identité“. Der Betreff steht jetzt auf **mehreren Filtern**
  (`filter-betreff`, `filter-betreff-2`, je unter 1400 Zeichen, `SUBJECT_QUERIES`; neue Phrasen ans Ende, dann ändert
  sich nur der letzte). Achtung: `scripts/security-label.mjs --apply` legt die neuen Filter an; die alten Betreff-Filter
  früherer Versionen entfernt der Inhaber von Hand (das Skript löscht nichts), danach Dry-Run: „vollständig“.
- neu (v1.5.0) Merkmal-Liste um Varianten und Französisch ergänzt (A782 a); To/Cc mit Anzeigenamen nach RFC 2047
  (`encodeAddressHeader`, auch in `buildMime`); Google-Token-Abrufe ohne Weiterleitung (`redirect: 'error'`) mit
  lesbarem Grund (`netzGrund`); Weiterleitungs-Befunde im `mail-guard` wie oben.
- `op-read` (v1.5.3): Ausgabelimit wird vor Zeitüberschreitung geprüft und heißt „Ausgabe zu groß (mehr als N Byte)“ (vorher „Ausgabe größer als N Byte“).
- neu (v1.4.0) `mail-guard` (Modul und Befehl); `gmail-setup` liest zusätzlich Weiterleitungen, Delegierungen, IMAP und POP (`readMailSettings`, nur GET) und exportiert `missingSecurityParts`, `isSecurityFilter`.
- neu (v1.3.0) `mailDelegation`, `access-mail`, `mail` (`draftMail`), `createCheckedDraft` mit `text` und `attachments`
  (`buildDraftMime`), `blockSecurityContent`, `security-mail`, `gmail-setup` mit `scripts/security-label.mjs`.
- neu (v1.2.0) `read/google`: die Lese-Funktionen von `access-read` (`driveQuery`, `driveInfo`, `driveDownload`, `sheetTabs`, `sheetValues`, `idFrom`, `nameQuery`, `folderQuery`) als eigener Export.
- neu (v1.1.0) `op-read`: `opRead`, `opVaultGet`, `vaultGetMit`, `opItemHead`, `opItemOtp` statt eigener `op`-Aufrufe je Werkzeug.
- `google-auth`: `GOOGLE_CONFIG_DIR`; `getAccessTokenFromFile` und `getDelegatedToken` nehmen optional `fetchImpl`;
  `configDir()` exportiert.

## Tests

```
npm test
```

Ohne echtes Netz (höchstens Server auf 127.0.0.1); Google und 1Password sind Attrappen, Token-Dateien erfundene Werte in Wegwerf-Ordnern.

## Lizenz

MIT, siehe `LICENSE`.
