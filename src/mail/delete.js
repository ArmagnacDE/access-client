// access-mail draft-delete: genau EINEN Entwurf löschen (Sascha 22.12.2026, Thema 139). Standard ist ein Probelauf mit
// denselben Prüfungen. Gmail löscht Entwürfe sofort und endgültig, ohne Papierkorb; Rückweg ist nur die Sicherung, darum
// kein Löschen ohne sie. Der Aufrufer konfiguriert den Gmail-Wächter vorher; Nachricht und Verlauf gehen durch ihn.

import { deleteCheckedDraft, GMAIL_COMPOSE, GMAIL_READONLY, resolveDraftId } from '../gmail.js';
import { AccessReadError } from '../read/accounts.js';
import { draftSummary, mailToken, MESSAGE_ID_RE, probe, readDraftMessage, removeBackup, saveDraftBackup, threadDrafts } from './existing-draft.js';

const NICHTS = 'nichts gelöscht';

/** Verlauf als IDs der Nachrichten außer `ohne`; ein Verlauf, den es nicht mehr gibt (404), ist leer. */
async function restOf({ readToken, mailbox, threadId, ohne, fetchImpl }) {
  try {
    const ids = (await threadDrafts({ token: readToken, mailbox, threadId, fetchImpl })).messages.map((m) => m.id);
    return { da: ids.includes(ohne), rest: ids.filter((id) => id !== ohne) };
  } catch (e) {
    if (e?.status === 404) return { da: false, rest: [] };
    throw e;
  }
}

/** Alle Prüfungen vor dem Löschen; schreibt nichts, jeder Fehler sagt „nichts gelöscht“. */
async function checkDelete({ keyFile, mailbox, message, fetchImpl }) {
  try {
    const readToken = await mailToken(keyFile, mailbox, GMAIL_READONLY, fetchImpl);
    const m = await readDraftMessage({ token: readToken, mailbox, id: message, format: 'metadata', fetchImpl });
    const { da, rest } = await restOf({ readToken, mailbox, threadId: m.threadId, ohne: message, fetchImpl });
    if (!da) throw new AccessReadError('Entwurf steht nicht mehr in seinem Verlauf');
    const composeToken = await mailToken(keyFile, mailbox, GMAIL_COMPOSE, fetchImpl);
    await resolveDraftId({ token: composeToken, mailbox, messageId: message, threadId: m.threadId, fetchImpl });
    return { readToken, composeToken, threadId: m.threadId, entwurf: draftSummary(m), rest };
  } catch (e) {
    if (e?.status === 404) throw new AccessReadError(`Kein Entwurf mit dieser Nachrichten-ID im Postfach (inzwischen bearbeitet, gesendet oder gelöscht); ${NICHTS}`);
    e.message = `${e.message}; ${NICHTS}`;
    throw e;
  }
}

/**
 * @param {{ keyFile: string, mailbox: string, message: string, apply?: boolean, backupDir: string,
 *   probeDelaysMs?: number[], fetchImpl?: typeof fetch }} o  message: Nachrichten-ID des Entwurfs; ohne apply Probelauf
 * @returns {Promise<{ probelauf, geloescht, postfach, verlauf, entwurf, uebrigeImVerlauf?, sicherung?, gegenprobe? }>}
 */
export async function deleteDraftMail({ keyFile, mailbox, message, apply = false, backupDir, probeDelaysMs, fetchImpl = fetch }) {
  if (typeof message !== 'string' || !MESSAGE_ID_RE.test(message)) throw new AccessReadError('draft-delete braucht genau eine Nachrichten-ID (--message)', { usage: true });
  const { readToken, composeToken, threadId, entwurf, rest } = await checkDelete({ keyFile, mailbox, message, fetchImpl });
  const kopf = { postfach: mailbox, verlauf: threadId, entwurf };
  if (apply !== true) return { probelauf: true, geloescht: false, ...kopf, uebrigeImVerlauf: rest.length };
  const { raw } = await readDraftMessage({ token: readToken, mailbox, id: message, threadId, format: 'raw', fetchImpl });
  const sicherung = saveDraftBackup({ dir: backupDir, mailbox, messageId: message, raw, nichts: NICHTS });
  try {
    await deleteCheckedDraft({ token: composeToken, expectedMailbox: mailbox, messageId: message, threadId, fetchImpl });
  } catch (e) {
    if (e?.nichtsGeschrieben) removeBackup(sicherung);
    else e.message = `${e.message}. Sicherung des Entwurfs: ${sicherung}`;
    throw e;
  }
  const gegenprobe = await probe(async () => {
    const nach = await restOf({ readToken, mailbox, threadId, ohne: message, fetchImpl });
    // Eine inzwischen eingegangene Mail ist kein Fehler; fehlen darf keine.
    return { ok: !nach.da && rest.every((id) => nach.rest.includes(id)), entwurfWeg: !nach.da, uebrigeVorher: rest.length, uebrigeNachher: nach.rest.length };
  }, probeDelaysMs);
  return { probelauf: false, geloescht: true, ...kopf, sicherung, gegenprobe };
}
