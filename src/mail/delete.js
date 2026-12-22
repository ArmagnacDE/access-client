// access-mail draft-delete: ausdrücklich genannte Entwürfe eines Postfachs löschen (Sascha 22.12.2026, Thema 139).
// Standard ist ein Probelauf mit denselben Prüfungen; er liefert je Entwurf den Stand, ohne den nichts gelöscht wird.
// Gmail löscht Entwürfe sofort und endgültig, ohne Papierkorb; Rückweg ist nur die Sicherung, darum kein Löschen ohne sie.
// Der Aufrufer konfiguriert den Gmail-Wächter vorher; Nachrichten und Verläufe gehen durch ihn.
//
// Ablauf mit apply: 1. alle prüfen und alle sichern, sonst wird keiner gelöscht. 2. je Entwurf direkt vor dem Löschen noch
// einmal prüfen (deleteCheckedDraft); bei Abweichung, Absage oder unklarem Ausgang Schluss, der Rest bleibt.

import { createHash } from 'node:crypto';
import { checkedDraftId, deleteCheckedDraft, draftExists, GMAIL_COMPOSE, GMAIL_READONLY } from '../gmail.js';
import { AccessReadError } from '../read/accounts.js';
import { redact } from '../read/cli.js';
import { completeMime, draftSummary, mailToken, MESSAGE_ID_RE, probe, readDraftMessage, removeBackup, saveDraftBackup, threadDrafts } from './existing-draft.js';
import { lockThread } from './thread-lock.js';

/**
 * Höchstens so viele Entwürfe je Aufruf: Die Rückfrage vor dem Löschen zeigt den ganzen Befehl, und sie fasst nur 512
 * Zeichen samt ihrem festen Text (Leno 22.12.2026). Test: „Löschbefehl passt in die Rückfrage“.
 */
export const DELETE_MAX = 5;
export const WEG = 'gelöscht';
export const DA = 'nicht gelöscht';
export const UNKLAR = 'unklar';

// <Entwurfs-ID>@<Nachrichten-ID>.<12 Hex>: Der Fingerabdruck gehört dazu, weil das API-Schema nicht zusichert, dass die
// Nachrichten-ID bei jeder Änderung wechselt.
const STAND_RE = /^([A-Za-z0-9_-]{1,200})@([A-Za-z0-9_-]{1,64})\.([0-9a-f]{12})$/;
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

/** IDs aller Nachrichten eines Verlaufs; ein Verlauf, den es nicht mehr gibt (404), ist leer. */
async function threadIds({ token, mailbox, threadId, fetchImpl }) {
  try {
    return (await threadDrafts({ token, mailbox, threadId, fetchImpl })).messages.map((m) => m.id);
  } catch (e) {
    if (e?.status === 404) return [];
    throw e;
  }
}

const meldung = (e) => redact(String(e?.message ?? e)).slice(0, 300);

/** Einen Entwurf prüfen und vollständig lesen; schreibt nichts. Ergänzt `e` um Angaben, Verlauf, raw und Stand. */
async function checkOne(e, { tokens, mailbox, sperre, fetchImpl }) {
  const lesen = { token: tokens.read, mailbox, fetchImpl };
  let kopf;
  try {
    kopf = await readDraftMessage({ ...lesen, id: e.nachrichtId, format: 'metadata' });
  } catch (x) {
    if (x?.status === 404) throw new AccessReadError('Diese Fassung ist nicht mehr im Postfach (inzwischen bearbeitet, gesendet oder gelöscht)');
    throw x;
  }
  const { nachrichtId, ...angaben } = draftSummary(kopf);
  Object.assign(e, { angaben: { ...angaben, geaendert: Number(kopf.internalDate) > 0 ? new Date(Number(kopf.internalDate)).toISOString() : null }, threadId: kopf.threadId });
  await sperre(e.threadId);
  // Der ganze Verlauf geht durch den Wächter: Eine Sicherheitsmail darin sperrt auch das Löschen
  e.verlaufVorher = await threadIds({ ...lesen, threadId: e.threadId });
  if (!e.verlaufVorher.includes(e.nachrichtId)) throw new AccessReadError('Entwurf steht nicht mehr in seinem Verlauf');
  e.entwurfId = await checkedDraftId({ token: tokens.compose, expectedMailbox: mailbox, messageId: e.nachrichtId, threadId: e.threadId, draftId: e.entwurfId, fetchImpl });
  const { raw } = await readDraftMessage({ ...lesen, id: e.nachrichtId, threadId: e.threadId, format: 'raw' });
  if (typeof raw !== 'string') throw new AccessReadError('Entwurf nicht vollständig lesbar');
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

/** Alle sichern, bevor der erste gelöscht wird; scheitert eine, bleibt keine liegen. */
function backupAll(alle, { mailbox, backupDir }) {
  for (const e of alle) {
    try {
      e.sicherung = saveDraftBackup({ dir: backupDir, mailbox, messageId: e.nachrichtId, raw: e.raw, nichts: 'nichts gelöscht' });
    } catch (x) {
      e.grund = meldung(x);
      dropBackups(alle);
      return false;
    }
  }
  return true;
}
/** Sicherungen von Entwürfen, die sicher noch im Postfach stehen, wieder entfernen. */
function dropBackups(alle) {
  for (const e of alle) if (e.status === DA && e.sicherung) { removeBackup(e.sicherung); delete e.sicherung; }
}

/** Einen Entwurf löschen. true: weitermachen; false: Schluss. */
async function deleteOne(e, { tokens, mailbox, probeDelaysMs, fetchImpl }) {
  try {
    await deleteCheckedDraft({ token: tokens.compose, expectedMailbox: mailbox, draftId: e.entwurfId, messageId: e.nachrichtId, threadId: e.threadId, previousRaw: e.raw, fetchImpl });
    e.status = WEG;
    return true;
  } catch (x) {
    e.grund = meldung(x);
    if (x?.nichtsGeschrieben) return false;
  }
  // Unklar (Abbruch, 5xx): nie ein zweites Löschen, nur nachlesen. „Noch da“ belegt nichts, Gmail kann noch daran arbeiten.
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
 *   probeDelaysMs?: number[], fetchImpl?: typeof fetch }} o  ohne apply Probelauf
 * @returns {Promise<{ probelauf: boolean, bestanden: boolean, postfach: string, geloescht: number, nichtGeloescht: number,
 *   unklar: number, entwuerfe: object[], gegenprobe?: object }>}  bestanden: Prüfung und Sicherung aller Entwürfe; wirft
 *   nicht für Fehler an einzelnen Entwürfen, sie stehen in `grund`
 */
export async function deleteDraftMails({ keyFile, mailbox, targets, apply = false, backupDir, probeDelaysMs, fetchImpl = fetch }) {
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
      for (const e of alle) if (!await deleteOne(e, { tokens, mailbox, probeDelaysMs, fetchImpl })) break;
      dropBackups(alle);
      if (alle.some((e) => e.status === WEG)) gegenprobe = await verify(alle, { tokens, mailbox, probeDelaysMs, fetchImpl });
    }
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
