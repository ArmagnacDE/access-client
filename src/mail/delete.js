// access-mail draft-delete: ausdrücklich genannte Entwürfe eines Postfachs löschen (Sascha 22.12.2026, Thema 139).
// Standard ist ein Probelauf mit denselben Prüfungen; er liefert je Entwurf den Stand, ohne den nichts gelöscht wird.
// Gmail löscht Entwürfe sofort und endgültig, ohne Papierkorb; Rückweg ist nur die Sicherung, darum kein Löschen ohne sie.
// Der Aufrufer konfiguriert den Gmail-Wächter vorher; Nachrichten und Verläufe gehen durch ihn.
//
// Ablauf mit apply: 1. alle prüfen und alle sichern, sonst wird keiner gelöscht. 2. je Entwurf direkt vor dem Löschen noch
// einmal prüfen (deleteCheckedDraft), dabei auch, ob alle noch ausstehenden in der Entwurfsliste stehen; bei Abweichung,
// Absage oder unklarem Ausgang Schluss, der Rest bleibt. 3. Sicherungen nur dort entfernen, wo der Entwurf nachweislich
// unverändert im Postfach steht: Sonst ist sie womöglich die letzte Fassung.

import { createHash } from 'node:crypto';
import { checkedDraftId, deleteCheckedDraft, draftExists, draftUnchanged, GMAIL_COMPOSE, GMAIL_READONLY } from '../gmail.js';
import { AccessReadError } from '../read/accounts.js';
import { redact } from '../read/cli.js';
import { completeMime, draftSummary, mailToken, MESSAGE_ID_RE, probe, readDraftMessage, removeBackup, saveDraftBackup, threadDrafts } from './existing-draft.js';
import { rawHeaders } from './mime-head.js';
import { lockThread } from './thread-lock.js';

/** Höchstens so viele Entwürfe je Aufruf; lange Adressen und IDs senken das über COMMAND_MAX weiter. */
export const DELETE_MAX = 5;
/**
 * Höchstlänge des ganzen Löschbefehls, gezählt samt „access-mail “. Die feste Form läuft ohne Rückfrage (Sascha 22.12.2026,
 * company-docs #348). Wo trotzdem eine kommt, zeigt sie nur die ersten 512 Zeichen; was dahinter stünde, gäbe ein Mensch
 * ungesehen frei. Fünf Entwürfe unserer Postfächer passen hinein.
 */
export const COMMAND_MAX = 512;
export const WEG = 'gelöscht';
export const DA = 'nicht gelöscht';
export const UNKLAR = 'unklar';

// <Entwurfs-ID>@<Nachrichten-ID>.<12 Hex>: Der Fingerabdruck gehört dazu, weil das API-Schema nicht zusichert, dass die
// Nachrichten-ID bei jeder Änderung wechselt. Entwurfs-ID wie DRAFT_ID_RE in gmail.js.
const STAND_RE = /^([A-Za-z0-9_-]{1,200}|s:[0-9]{1,198})@([A-Za-z0-9_-]{1,64})\.([0-9a-f]{12})$/;
const fingerprint = (raw) => createHash('sha256').update(Buffer.from(raw, 'base64url')).digest('hex').slice(0, 12);

/**
 * Angaben des Aufrufs prüfen, ohne Netz: `drafts` mit Stand (--draft), `messages` nur IDs (--message, nur im Probelauf).
 * @returns {Array<{ nachrichtId: string, entwurfId: string|null, abdruck: string|null }>}
 */
export function parseTargets({ drafts = [], messages = [], apply = false }) {
  const falsch = (t) => new AccessReadError(`draft-delete: ${t}`, { usage: true });
  if (apply && messages.length) throw falsch('--message geht nur im Probelauf; mit --delete je Entwurf --draft mit dem Stand aus dem Probelauf');
  const ziele = drafts.map((d) => {
    const m = STAND_RE.exec(d);
    if (!m) throw falsch('Stand aus dem Probelauf fehlt oder ist unvollständig (--draft <Entwurfs-ID>@<Nachrichten-ID>.<Fingerabdruck>)');
    return { entwurfId: m[1], nachrichtId: m[2], abdruck: m[3] };
  });
  for (const id of messages) {
    if (!MESSAGE_ID_RE.test(id)) throw falsch('--message braucht genau eine Nachrichten-ID');
    ziele.push({ entwurfId: null, nachrichtId: id, abdruck: null });
  }
  if (!ziele.length) throw falsch('mindestens ein Entwurf nötig (--message im Probelauf, --draft mit --delete)');
  if (ziele.length > DELETE_MAX) throw falsch(`höchstens ${DELETE_MAX} Entwürfe je Aufruf`);
  for (const feld of ['entwurfId', 'nachrichtId']) {
    const ids = ziele.map((z) => z[feld]).filter((x) => x != null);
    if (new Set(ids).size !== ids.length) throw falsch('ein Entwurf ist doppelt angegeben');
  }
  return ziele;
}

/** IDs aller Nachrichten eines Verlaufs; ein Verlauf, den es laut Gmail nicht mehr gibt (404 notFound), ist leer. */
async function threadIds({ token, mailbox, threadId, fetchImpl }) {
  try {
    return (await threadDrafts({ token, mailbox, threadId, fetchImpl })).messages.map((m) => m.id);
  } catch (e) {
    if (e?.notFound) return [];
    throw e;
  }
}

const meldung = (e) => redact(String(e?.message ?? e)).slice(0, 300);

/** Einen Entwurf prüfen und vollständig lesen; schreibt nichts. Ergänzt `e` um Angaben, Verlauf, raw und Stand. */
async function checkOne(e, { tokens, mailbox, sperre, fetchImpl }) {
  const lesen = { token: tokens.read, mailbox, fetchImpl };
  // Eine Lesung für alles: Empfänger und Betreff, die ein Mensch freigibt, kommen aus denselben Bytes wie der Fingerabdruck
  let m;
  try {
    m = await readDraftMessage({ ...lesen, id: e.nachrichtId, format: 'raw' });
  } catch (x) {
    if (x?.notFound) throw new AccessReadError('Diese Fassung ist nicht mehr im Postfach (inzwischen bearbeitet, gesendet oder gelöscht)');
    throw x;
  }
  const { raw, internalDate, threadId } = m;
  if (typeof raw !== 'string') throw new AccessReadError('Entwurf nicht vollständig lesbar');
  const { nachrichtId, ...angaben } = draftSummary({ id: m.id, internalDate, payload: { headers: rawHeaders(raw) } });
  Object.assign(e, { angaben: { ...angaben, geaendert: Number(internalDate) > 0 ? new Date(Number(internalDate)).toISOString() : null }, threadId });
  await sperre(e.threadId);
  // Der ganze Verlauf geht durch den Wächter: Eine Sicherheitsmail darin sperrt auch das Löschen
  e.verlaufVorher = await threadIds({ ...lesen, threadId: e.threadId });
  if (!e.verlaufVorher.includes(e.nachrichtId)) throw new AccessReadError('Entwurf steht nicht mehr in seinem Verlauf');
  e.entwurfId = await checkedDraftId({ token: tokens.compose, expectedMailbox: mailbox, messageId: e.nachrichtId, threadId: e.threadId, draftId: e.entwurfId, fetchImpl });
  const abdruck = fingerprint(raw);
  if (e.abdruck != null && e.abdruck !== abdruck) throw new AccessReadError('Entwurf wurde seit dem Probelauf geändert');
  if (!completeMime(raw)) throw new AccessReadError('Sicherung nicht möglich: Gmail lieferte keinen vollständigen Entwurf');
  Object.assign(e, { raw, stand: `${e.entwurfId}@${e.nachrichtId}.${abdruck}` });
}

/** Alle prüfen, auch wenn einer scheitert: Die Ausgabe nennt jeden Grund. true, wenn alle bestehen. */
async function checkAll(alle, { keyFile, mailbox, sperre, fetchImpl }) {
  let tokens;
  try {
    tokens = { read: await mailToken(keyFile, mailbox, GMAIL_READONLY, fetchImpl), compose: await mailToken(keyFile, mailbox, GMAIL_COMPOSE, fetchImpl) };
  } catch (x) {
    for (const e of alle) e.grund = meldung(x);
    return null;
  }
  for (const e of alle) {
    try { await checkOne(e, { tokens, mailbox, sperre, fetchImpl }); } catch (x) { e.grund = meldung(x); }
  }
  return alle.some((e) => e.grund) ? null : tokens;
}

/** Alle sichern, bevor der erste gelöscht wird; false, wenn eine scheitert. */
function backupAll(alle, { mailbox, backupDir }) {
  for (const e of alle) {
    try {
      e.sicherung = saveDraftBackup({ dir: backupDir, mailbox, messageId: e.nachrichtId, raw: e.raw, nichts: 'nichts gelöscht' });
    } catch (x) {
      e.grund = meldung(x);
      return false;
    }
  }
  return true;
}
/**
 * Unbenutzte Sicherungen entfernen, aber nur nach einer neuen Lesung, die den Entwurf unverändert zeigt. Ist er inzwischen
 * geändert, gesendet, weg oder nicht lesbar, bleibt die Sicherung und steht in der Ausgabe.
 */
async function dropBackups(alle, { tokens, mailbox, fetchImpl }) {
  for (const e of alle.filter((x) => x.status === DA && x.sicherung)) {
    if (!await draftUnchanged({ token: tokens.compose, mailbox, draftId: e.entwurfId, messageId: e.nachrichtId, threadId: e.threadId, previousRaw: e.raw, fetchImpl })) continue;
    removeBackup(e.sicherung);
    delete e.sicherung;
  }
}

/** Einen Entwurf löschen, wenn auch alle danach ausstehenden (`rest`) noch in der Liste stehen. true: weitermachen; false: Schluss. */
async function deleteOne(e, rest, { tokens, mailbox, probeDelaysMs, fetchImpl, deleteImpl }) {
  try {
    const pending = rest.map((x) => ({ draftId: x.entwurfId, messageId: x.nachrichtId, threadId: x.threadId }));
    await deleteCheckedDraft({ token: tokens.compose, expectedMailbox: mailbox, draftId: e.entwurfId, messageId: e.nachrichtId, threadId: e.threadId, previousRaw: e.raw, pending, fetchImpl, deleteImpl });
    e.status = WEG;
    return true;
  } catch (x) {
    if (x?.fehlend) {
      for (const r of rest) if (x.fehlend.includes(r.entwurfId)) r.grund = 'Entwurf steht nicht mehr so in der Entwurfsliste (inzwischen bearbeitet, gesendet oder gelöscht)';
      return false;
    }
    e.grund = meldung(x);
    if (x?.nichtsGeschrieben) return false;
  }
  // Unklar (Abbruch, 5xx, Weiterleitung, Antwort nicht von Gmail): nie ein zweites Löschen, nur nachlesen. „Noch da“ belegt
  // nichts, Gmail kann noch daran arbeiten.
  e.status = UNKLAR;
  const nach = await probe(async () => ({ ok: !await draftExists({ token: tokens.compose, mailbox, draftId: e.entwurfId, fetchImpl }) }), probeDelaysMs);
  if (!nach.ok) return false;
  Object.assign(e, { status: WEG, grund: 'Antwort auf das Löschen unklar, nachgelesen: Entwurf ist weg' });
  return true;
}

/** Gegenprobe je Verlauf: gelöschte weg, alle übrigen Nachrichten noch da. Neue Mails sind kein Fehler. */
async function verify(alle, { tokens, mailbox, probeDelaysMs, fetchImpl }) {
  const verlaeufe = [];
  for (const threadId of new Set(alle.filter((e) => e.status === WEG).map((e) => e.threadId))) {
    const hier = alle.filter((e) => e.threadId === threadId);
    const weg = hier.filter((e) => e.status === WEG).map((e) => e.nachrichtId);
    const offen = hier.filter((e) => e.status === UNKLAR).map((e) => e.nachrichtId);
    const rest = hier[0].verlaufVorher.filter((id) => !weg.includes(id) && !offen.includes(id));
    verlaeufe.push({ verlauf: threadId, ...await probe(async () => {
      const nach = await threadIds({ token: tokens.read, mailbox, threadId, fetchImpl });
      const entwuerfeWeg = !weg.some((id) => nach.includes(id));
      return { ok: entwuerfeWeg && rest.every((id) => nach.includes(id)), entwuerfeWeg, uebrigeVorher: rest.length, uebrigeNachher: nach.filter((id) => !weg.includes(id) && !offen.includes(id)).length };
    }, probeDelaysMs) });
  }
  return { ok: verlaeufe.every((v) => v.ok), verlaeufe };
}

/**
 * @param {{ keyFile: string, mailbox: string, targets: ReturnType<typeof parseTargets>, apply?: boolean, backupDir: string,
 *   probeDelaysMs?: number[], fetchImpl?: typeof fetch, deleteImpl?: Function }} o  ohne apply Probelauf; fetchImpl nur
 *   fürs Lesen, deleteImpl (Löschen, siehe deleteCheckedDraft) nur für Tests
 * @returns {Promise<{ probelauf: boolean, bestanden: boolean, postfach: string, geloescht: number, nichtGeloescht: number,
 *   unklar: number, entwuerfe: object[], gegenprobe?: object }>}  bestanden: Prüfung und Sicherung aller Entwürfe; wirft
 *   nicht für Fehler an einzelnen Entwürfen, sie stehen in `grund`
 */
export async function deleteDraftMails({ keyFile, mailbox, targets, apply = false, backupDir, probeDelaysMs, fetchImpl = fetch, deleteImpl }) {
  const alle = targets.map((z) => ({ ...z, status: DA }));
  const loeschen = apply === true;
  if (loeschen && alle.some((e) => e.entwurfId == null || e.abdruck == null)) throw new AccessReadError('draft-delete: Stand aus dem Probelauf fehlt', { usage: true });
  // Dieselbe Sperre wie draft --replace, je Verlauf einmal; im Probelauf unnötig, er schreibt nichts
  const sperren = new Map();
  const sperre = async (threadId) => { if (loeschen && !sperren.has(threadId)) sperren.set(threadId, await lockThread({ mailbox, threadId })); };
  let gegenprobe;
  let bestanden;
  try {
    const tokens = await checkAll(alle, { keyFile, mailbox, sperre, fetchImpl });
    bestanden = Boolean(tokens) && (!loeschen || backupAll(alle, { mailbox, backupDir }));
    if (loeschen && bestanden) {
      for (const [i, e] of alle.entries()) if (!await deleteOne(e, alle.slice(i + 1), { tokens, mailbox, probeDelaysMs, fetchImpl, deleteImpl })) break;
    }
    if (loeschen && tokens) await dropBackups(alle, { tokens, mailbox, fetchImpl });
    if (alle.some((e) => e.status === WEG)) gegenprobe = await verify(alle, { tokens, mailbox, probeDelaysMs, fetchImpl });
  } finally {
    for (const freigeben of sperren.values()) await freigeben();
  }
  if (loeschen) for (const e of alle) if (e.status === DA) e.grund ??= bestanden ? 'nicht versucht, vorher abgebrochen' : 'nicht versucht, die Prüfung ist nicht für alle bestanden';
  const zahl = (s) => alle.filter((e) => e.status === s).length;
  return {
    probelauf: !loeschen, bestanden, postfach: mailbox, geloescht: zahl(WEG), nichtGeloescht: zahl(DA), unklar: zahl(UNKLAR),
    entwuerfe: alle.map((e) => ({
      entwurfId: e.entwurfId, nachrichtId: e.nachrichtId, ...(e.stand ? { stand: e.stand } : {}), status: e.status, ...e.angaben,
      ...(e.grund ? { grund: e.grund } : {}), ...(e.sicherung ? { sicherung: e.sicherung } : {}),
    })),
    ...(gegenprobe ? { gegenprobe } : {}),
  };
}
