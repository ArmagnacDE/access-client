// Client des Mail-Entwurfsdienstes (S560 „Mail-Entwurfsdienst ohne Senden“, Board F754 b).
//
// Ist ACCESS_MAIL_SERVICE gesetzt (absoluter Pfad eines Unix-Sockets), holt kein Prozess mehr selbst einen Gmail-Token:
// getDelegatedToken gibt für Gmail-Scopes den Platzhalter MAIL_SERVICE_TOKEN zurück, ohne den Schlüssel zu lesen, und
// src/gmail.js schickt jeden Aufruf mit diesem Platzhalter an den Dienst statt an Google. Den echten Token hat nur der
// Dienst; er kennt kein Senden (src/mail-service/server.js). Fehlt der Dienst, scheitert der Aufruf: kein Rückfall auf
// einen eigenen Schlüssel oder auf Google direkt.

import http from 'node:http';
import { basename, isAbsolute } from 'node:path';

/** Platzhalter statt eines Tokens: steht für „über den Dienst“, taugt bei Google für nichts. */
export const MAIL_SERVICE_TOKEN = 'mail-service:no-token';
export const isServiceToken = (t) => t === MAIL_SERVICE_TOKEN;

const GMAIL_SCOPE = /^https:\/\/www\.googleapis\.com\/auth\/gmail\.[a-z.]+$|^https:\/\/mail\.google\.com\/$/;
const API_PATH = /^\/gmail\/v1\/users\//;
const BODY_MAX = 64 * 1024 * 1024; // Antwort des Dienstes; ein Anhang mit 25 MB ist als JSON gut 34 MB
const CALLER_RE = /[^A-Za-z0-9._:@-]/g;

/** Socket des Dienstes aus der Umgebung, oder null. Ein relativer Pfad ist ein Fehler, nie „kein Dienst“. */
export function mailServiceSocket(env = process.env) {
  const s = env.ACCESS_MAIL_SERVICE;
  if (s == null || s === '') return null;
  if (!isAbsolute(s)) throw new Error('ACCESS_MAIL_SERVICE muss ein absoluter Pfad zum Socket des Mail-Entwurfsdienstes sein');
  return s;
}

/** Gilt der Dienst für diese Scopes? Nur wenn alle Gmail-Scopes sind (Drive, Sheets und Kalender bleiben beim Schlüssel). */
export const serviceCoversScopes = (scopes, env = process.env) =>
  Array.isArray(scopes) && scopes.length > 0 && scopes.every((s) => GMAIL_SCOPE.test(String(s))) && mailServiceSocket(env) != null;

/** Wer ruft (nur fürs Protokoll, nicht geprüft): ACCESS_MAIL_CALLER oder der Skriptname. */
function caller(env) {
  return String(env.ACCESS_MAIL_CALLER || basename(process.argv[1] || 'node')).replace(CALLER_RE, '').slice(0, 60) || 'unbekannt';
}

/**
 * fetch-artiger Aufruf an den Dienst: Methode, Pfad samt Abfrage und Rumpf gehen unverändert hin, der Authorization-Kopf
 * nicht. Genau eine Anfrage, keine Weiterleitung, keine Wiederholung (node:http tut beides nie). Eine abgebrochene Antwort
 * ist ein Fehler, nie eine leere Antwort.
 * @returns {Promise<{ ok: boolean, status: number, json: () => Promise<any> }>}
 */
export function mailServiceFetch(url, init = {}, { socket = mailServiceSocket(), env = process.env } = {}) {
  return new Promise((ok, fehler) => {
    let u;
    try { u = new URL(String(url)); } catch { fehler(new Error('Mail-Entwurfsdienst: Adresse ungültig')); return; }
    if (u.protocol !== 'https:' || !API_PATH.test(u.pathname)) { fehler(new Error('Mail-Entwurfsdienst: nur Gmail-Pfade (/gmail/v1/users/…)')); return; }
    if (!socket) { fehler(new Error('Mail-Entwurfsdienst: ACCESS_MAIL_SERVICE nicht gesetzt')); return; }
    const headers = { 'X-Caller': caller(env) };
    if (init.body != null) headers['Content-Type'] = 'application/json';
    const req = http.request({ socketPath: socket, method: init.method ?? 'GET', path: u.pathname + u.search, headers, signal: init.signal, agent: false }, (res) => {
      const teile = []; let laenge = 0; let zuGross = false;
      res.on('data', (c) => { laenge += c.length; if (laenge > BODY_MAX) { zuGross = true; res.destroy(); } else teile.push(c); });
      res.on('error', fehler);
      res.on('close', () => { if (zuGross) fehler(new Error('Mail-Entwurfsdienst: Antwort zu groß')); });
      res.on('end', () => {
        const text = Buffer.concat(teile).toString('utf8');
        ok({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, json: async () => JSON.parse(text) });
      });
    });
    req.on('error', (e) => fehler(Object.assign(new Error(`Mail-Entwurfsdienst nicht erreichbar (${e?.code ?? e?.name ?? 'Fehler'})`), { code: e?.code, cause: e })));
    req.end(init.body ?? undefined);
  });
}
