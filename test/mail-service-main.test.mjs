// Start des Mail-Entwurfsdienstes (S560 „Mail-Entwurfsdienst ohne Senden“): Schlüssel nur aus dem systemd-Credential oder
// per 1Password beim Start, nie aus der Umgebung des Aufrufers; kein Start, wenn der Prozess selbst ACCESS_MAIL_SERVICE
// sieht (sonst fragte er sich selbst). Ohne Netz und ohne echtes 1Password: Der Dienst bekommt nur Anfragen, die er
// ablehnt, bevor er einen Token holt; 1Password ist eine Attrappe für execFile.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { SA_KEY, DOM } from './helpers/google-mail-fake.mjs';
import { tmpDir } from './helpers/tmpdir.mjs';
import { loadServiceKey, startMailService } from '../src/mail-service/main.js';

const CFG = { domains: [DOM], blockedLabel: 'agent-no-read' };

function setup(t, { key = true, opToken = false } = {}) {
  const dir = tmpDir('mail-service-main-', t);
  const cred = path.join(dir, 'cred');
  fs.mkdirSync(cred, { mode: 0o700 });
  if (key) fs.writeFileSync(path.join(cred, 'sa-key'), JSON.stringify(SA_KEY), { mode: 0o400 });
  if (opToken) fs.writeFileSync(path.join(cred, 'op-token'), 'ops_attrappe_' + 'x'.repeat(40), { mode: 0o400 });
  const cfg = path.join(dir, 'config.json');
  fs.writeFileSync(cfg, JSON.stringify(CFG));
  return { dir, cred, cfg };
}

test('Schlüssel aus dem Credential sa-key; ohne Credential und ohne op-token: Fehler, kein Rückfall', async (t) => {
  const { cred } = setup(t);
  const k = await loadServiceKey({ env: { CREDENTIALS_DIRECTORY: cred } });
  assert.equal(k.client_email, SA_KEY.client_email);
  const leer = setup(t, { key: false });
  await assert.rejects(loadServiceKey({ env: { CREDENTIALS_DIRECTORY: leer.cred } }), /kein Schlüssel/);
  await assert.rejects(loadServiceKey({ env: {} }), /CREDENTIALS_DIRECTORY/);
  // eine Schlüsseldatei aus der Umgebung zählt nicht
  await assert.rejects(loadServiceKey({ env: { GOOGLE_SERVICE_ACCOUNT_FILE: path.join(cred, 'x.json'), CREDENTIALS_DIRECTORY: leer.cred } }), /kein Schlüssel/);
});

test('Schlüssel per 1Password: op-token aus dem Credential, Dokument aus MAIL_SERVICE_KEY_OP (Attrappe für op)', async (t) => {
  const { cred } = setup(t, { key: false, opToken: true });
  const aufrufe = [];
  const exec = (bin, args, opts, cb) => { aufrufe.push({ bin, args, env: opts.env }); cb(null, Buffer.from(JSON.stringify(SA_KEY)), Buffer.alloc(0)); };
  const k = await loadServiceKey({ env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_KEY_OP: 'ai-mail-service/sa-mail-jobs' }, exec });
  assert.equal(k.client_email, SA_KEY.client_email);
  assert.equal(aufrufe.length, 1);
  assert.deepEqual(aufrufe[0].args.slice(0, 4), ['document', 'get', 'sa-mail-jobs', '--vault']);
  assert.match(aufrufe[0].env.OP_SERVICE_ACCOUNT_TOKEN, /^ops_attrappe_/);
  await assert.rejects(loadServiceKey({ env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_KEY_OP: 'kaputt' }, exec }), /MAIL_SERVICE_KEY_OP/);
});

test('Kein Start, wenn der Dienst selbst ACCESS_MAIL_SERVICE sieht', async (t) => {
  const { cred, cfg } = setup(t);
  await assert.rejects(startMailService({ env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_CONFIG: cfg, ACCESS_MAIL_SERVICE: '/run/x.sock' } }), /ACCESS_MAIL_SERVICE/);
});

test('Start auf Sockets (Probe-Weg MAIL_SERVICE_SOCKETS), Absage ohne Token, Protokollzeile mit Socket-Namen', async (t) => {
  const { dir, cred, cfg } = setup(t);
  const sock = path.join(dir, 'agents.sock');
  const zeilen = [];
  let tokenGeholt = 0;
  const svc = await startMailService({
    env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_CONFIG: cfg, MAIL_SERVICE_SOCKETS: `agents=${sock}` },
    fetchImpl: async () => { tokenGeholt++; throw new Error('kein Netz im Test'); },
    audit: (e) => zeilen.push(e),
  });
  t.after(() => svc.close());
  const st = await new Promise((ok, fehler) => {
    const req = http.request({ socketPath: sock, agent: false, method: 'POST', path: `/gmail/v1/users/hello%40${DOM}/messages/send`, headers: { 'X-Caller': 'probe' } }, (res) => { res.resume(); res.on('end', () => ok(res.statusCode)); });
    req.on('error', fehler); req.end('{}');
  });
  assert.equal(st, 403);
  assert.equal(tokenGeholt, 0);
  assert.equal(zeilen.at(-1).socket, 'agents');
  assert.equal(zeilen.at(-1).caller, 'probe');
  // Der Socket ist nur für Besitzer und Gruppe (0660), nie für alle
  assert.equal(fs.statSync(sock).mode & 0o007, 0);
});

test('Systemd-Sockets: LISTEN_FDS ohne passende LISTEN_PID wird abgelehnt', async (t) => {
  const { cred, cfg } = setup(t);
  await assert.rejects(startMailService({ env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_CONFIG: cfg, LISTEN_FDS: '1', LISTEN_PID: '1', LISTEN_FDNAMES: 'agents' } }), /LISTEN_PID/);
  await assert.rejects(startMailService({ env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_CONFIG: cfg } }), /kein Socket/);
});

test('Fable: unter systemd ohne STATE_DIRECTORY kein Start (Löschzähler muss Neustarts überstehen)', async (t) => {
  const { cred, cfg } = setup(t);
  await assert.rejects(startMailService({ env: { CREDENTIALS_DIRECTORY: cred, MAIL_SERVICE_CONFIG: cfg, LISTEN_FDS: '1', LISTEN_PID: String(process.pid), LISTEN_FDNAMES: 'sascha' } }), /STATE_DIRECTORY/);
});
