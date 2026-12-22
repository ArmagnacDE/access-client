// Start des Mail-Entwurfsdienstes (S560 „Mail-Entwurfsdienst ohne Senden“). Läuft als systemd-Dienst unter einem eigenen
// Nutzer (Unraid mail-draft-service/, Einrichtung dort):
//   - Sockets per systemd-Socket-Aktivierung (LISTEN_FDS, LISTEN_PID, LISTEN_FDNAMES = Name je Socket, z. B. „agents“,
//     „sessions“); Gruppe und Rechte setzt die .socket-Unit (SocketGroup, SocketMode=0660). Nur für Proben:
//     MAIL_SERVICE_SOCKETS="<name>=<pfad>,…" (der Dienst legt sie selbst an, Rechte 0660).
//   - Schlüssel nur aus dem Credentials-Ordner der Unit ($CREDENTIALS_DIRECTORY, LoadCredential=): die Datei „sa-key“
//     (Schlüssel des Dienstkontos) oder „op-token“ (Token eines 1Password-Service-Accounts) und dazu
//     MAIL_SERVICE_KEY_OP="<tresor>/<eintrag>" (Dokument mit dem Schlüssel, gelesen beim Start). Eine Schlüsseldatei aus
//     anderen Umgebungsvariablen zählt nicht.
//   - Konfiguration MAIL_SERVICE_CONFIG (Standard /etc/mail-draft-service/config.json), Aufbau validateServiceConfig.
//   - Protokoll: je Anfrage eine JSON-Zeile auf stdout (journald).

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { getDelegatedToken, parseServiceAccountKey } from '../google-auth.js';
import { configureGmailGuard } from '../gmail.js';
import { opDocumentGet } from '../op-read.js';
import { createMailService, validateServiceConfig } from './server.js';

const NAME_RE = /^[a-z][a-z0-9-]{0,30}$/;
const OP_REF_RE = /^([^/\u0000-\u001f]{1,100})\/([^/\u0000-\u001f]{1,128})$/;

function credential(env, name) {
  const dir = env.CREDENTIALS_DIRECTORY;
  if (!dir || !path.isAbsolute(dir)) throw new Error('Mail-Entwurfsdienst: CREDENTIALS_DIRECTORY fehlt (LoadCredential= in der Unit)');
  const p = path.join(dir, name);
  try { return fs.readFileSync(p); } catch (e) { if (e?.code === 'ENOENT') return null; throw new Error(`Mail-Entwurfsdienst: Credential ${name} nicht lesbar (${e?.code ?? 'Fehler'})`); }
}

/** Schlüssel des Dienstkontos: Credential sa-key, sonst per 1Password (Credential op-token + MAIL_SERVICE_KEY_OP). */
export async function loadServiceKey({ env = process.env, exec = execFile } = {}) {
  const datei = credential(env, 'sa-key');
  if (datei) {
    try { return parseServiceAccountKey(datei); } finally { datei.fill(0); }
  }
  const opToken = credential(env, 'op-token');
  if (!opToken) throw new Error('Mail-Entwurfsdienst: kein Schlüssel (Credential sa-key oder op-token fehlt)');
  const token = opToken.toString('utf8').trim();
  opToken.fill(0);
  const m = OP_REF_RE.exec(String(env.MAIL_SERVICE_KEY_OP ?? ''));
  if (!m) throw new Error('Mail-Entwurfsdienst: MAIL_SERVICE_KEY_OP fehlt oder hat nicht die Form <tresor>/<eintrag>');
  const doc = await opDocumentGet({ vault: m[1], item: m[2], token, exec });
  try { return parseServiceAccountKey(doc); } finally { doc.fill(0); }
}

/** Sockets: von systemd (LISTEN_FDS) oder für Proben aus MAIL_SERVICE_SOCKETS. */
function socketsOf(env) {
  if (env.LISTEN_FDS) {
    if (String(env.LISTEN_PID) !== String(process.pid)) throw new Error('Mail-Entwurfsdienst: LISTEN_PID passt nicht zu diesem Prozess');
    const n = Number(env.LISTEN_FDS);
    const namen = String(env.LISTEN_FDNAMES ?? '').split(':');
    if (!Number.isInteger(n) || n < 1 || n > 8 || namen.length !== n || namen.some((x) => !NAME_RE.test(x))) throw new Error('Mail-Entwurfsdienst: LISTEN_FDS/LISTEN_FDNAMES ungültig (FileDescriptorName= je Socket-Unit)');
    return namen.map((name, i) => ({ name, listen: { fd: 3 + i } }));
  }
  if (env.MAIL_SERVICE_SOCKETS) {
    return String(env.MAIL_SERVICE_SOCKETS).split(',').map((x) => {
      const [name, p] = x.split('=');
      if (!NAME_RE.test(name ?? '') || !p || !path.isAbsolute(p)) throw new Error('Mail-Entwurfsdienst: MAIL_SERVICE_SOCKETS ungültig (<name>=<absoluter pfad>,…)');
      return { name, listen: { path: p }, path: p };
    });
  }
  throw new Error('Mail-Entwurfsdienst: kein Socket (LISTEN_FDS von systemd oder MAIL_SERVICE_SOCKETS)');
}

/**
 * Dienst starten. Gibt { close } zurück.
 * @param {{ env?: object, fetchImpl?: typeof fetch, exec?: typeof execFile, audit?: (e: object) => void }} [o]
 */
export async function startMailService({ env = process.env, fetchImpl = fetch, exec = execFile, audit } = {}) {
  // Der Dienst selbst nie über einen Dienst: sonst fragte getDelegatedToken sich selbst
  if (env.ACCESS_MAIL_SERVICE) throw new Error('Mail-Entwurfsdienst: ACCESS_MAIL_SERVICE darf im Dienst nicht gesetzt sein');
  const sockets = socketsOf(env);
  // unter systemd muss der Löschzähler Neustarts überstehen (Fable S560): ohne StateDirectory= kein Start
  if (env.LISTEN_FDS && !env.STATE_DIRECTORY) throw new Error('Mail-Entwurfsdienst: STATE_DIRECTORY fehlt (StateDirectory= in der Unit)');
  const cfgPfad = env.MAIL_SERVICE_CONFIG || '/etc/mail-draft-service/config.json';
  let roh;
  try { roh = JSON.parse(fs.readFileSync(cfgPfad, 'utf8')); } catch (e) { throw new Error(`Mail-Entwurfsdienst: Konfiguration ${cfgPfad} nicht lesbar (${e?.code ?? 'kein JSON'})`); }
  const config = validateServiceConfig(roh);
  configureGmailGuard({ blockedLabel: config.blockedLabel, requireLabel: config.requireLabel, blockSecurityContent: config.blockSecurityContent });
  const key = await loadServiceKey({ env, exec });
  const svc = createMailService({
    config,
    getToken: (mailbox, scope) => getDelegatedToken({ key, sub: mailbox, scopes: [scope], allowedScopes: [scope], fetchImpl, viaMailService: false }),
    fetchImpl,
    // Zähler der Löschungen übersteht Neustarts (StateDirectory= der Unit, Codex S560 B4)
    statePath: env.STATE_DIRECTORY ? path.join(env.STATE_DIRECTORY.split(':')[0], 'draft-deletes.json') : null,
    ...(audit ? { audit } : {}),
  });
  const servers = [];
  for (const s of sockets) {
    const server = http.createServer({ requestTimeout: 120_000, headersTimeout: 20_000 }, (req, res) => {
      svc.handle(req, res, { socket: s.name }).catch(() => { if (!res.headersSent) { res.writeHead(500); res.end(); } else res.destroy(); });
    });
    await new Promise((ok, fehler) => { server.once('error', fehler); server.listen(s.listen, ok); });
    if (s.path) fs.chmodSync(s.path, 0o660);
    servers.push(server);
  }
  return {
    close: () => Promise.all(servers.map((s) => new Promise((ok) => { s.close(ok); s.closeAllConnections(); }))),
  };
}
