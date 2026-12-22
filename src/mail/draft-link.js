// Link auf genau einen Entwurf (S544): Gmail hat keine Adresse, die einen Entwurf auf jedem Gerät öffnet. Führt eine
// eigene Oberfläche das Postfach, zeigt der Link dorthin; sonst bleibt der Link auf die Entwürfe in Gmail.
//
// Welche Postfächer das sind, gehört dem Betreiber, nicht dem Paket: draft-links.json neben read.json, optional,
// { "<postfach>": "<https-Anfang>" }. An den Anfang kommt die Verlauf-ID; die Nachrichten-ID wechselt beim Bearbeiten.
// Eine eigene Datei und kein Feld in read.json, denn Versionen vor v1.16.0 lehnen dort unbekannte Felder ab: Der Rückweg
// auf eine ältere Version bräuchte sonst erst eine andere Konfiguration.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { AccessReadError, configPath } from '../read/accounts.js';
import { MESSAGE_ID_RE } from './existing-draft.js';

const BOX = /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/;
// Ohne Zugangsdaten, Abfrage und Anker; das Ende trennt die Verlauf-ID ab
const START = /^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?\/(?:[A-Za-z0-9._~/-]*[/-])?$/;

/** draft-links.json lesen → { <postfach klein>: <Anfang> }; fehlt sie: {}. Kaputt: Fehler, nennt nie Dateiinhalte. */
export function loadDraftLinks({ env = process.env, readFile = readFileSync } = {}) {
  const p = join(dirname(configPath(env)), 'draft-links.json');
  const fehler = (t) => new AccessReadError(`Konfiguration ${p}: ${t}`);
  let roh;
  try { roh = readFile(p, 'utf8'); } catch (e) {
    if (e?.code === 'ENOENT') return {};
    throw fehler(`nicht lesbar (${e?.code ?? 'Fehler'})`);
  }
  let cfg;
  try { cfg = JSON.parse(roh); } catch { throw fehler('kein gültiges JSON'); }
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) throw fehler('kein Objekt');
  const eintraege = Object.entries(cfg).filter(([k]) => k !== '_doc').map(([k, v]) => [k.toLowerCase(), v]);
  if (eintraege.some(([box]) => !BOX.test(box))) throw fehler('jeder Eintrag braucht eine volle Adresse als Namen');
  if (new Set(eintraege.map(([box]) => box)).size !== eintraege.length) throw fehler('Postfach doppelt');
  if (eintraege.some(([, v]) => typeof v !== 'string' || !START.test(v))) throw fehler('jeder Wert muss eine https-Adresse sein, die auf / oder - endet');
  return Object.fromEntries(eintraege);
}

/** Link für die Ausgabe: genau dieser Entwurf, sonst der Ordner in Gmail (Postfach nicht eingetragen, kein Verlauf bekannt). */
export function draftLink({ mailbox, threadId, draftLinks = {} }) {
  const box = String(mailbox).toLowerCase();
  if (Object.hasOwn(draftLinks ?? {}, box) && MESSAGE_ID_RE.test(String(threadId ?? ''))) return `${draftLinks[box]}${threadId}`;
  return `https://mail.google.com/mail/?authuser=${encodeURIComponent(mailbox)}#drafts`;
}
