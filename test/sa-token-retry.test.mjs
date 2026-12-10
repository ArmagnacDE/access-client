// S337 (Restpunkte nach S129): Der Dienstkonto-Token-Abruf versucht es bei vorübergehenden Fehlern des Token-Endpunkts
// (internal_failure, HTTP 5xx, 429, Netzfehler) bis zu dreimal; dauerhafte Fehler (invalid_grant, Redirect) brechen
// sofort ab. Anlass: Bestellkette 26.11.–10.12. sechs Abbrüche bei ~463 Läufen, der nächste Lauf ging jeweils durch.
// Kein Netz: fetch ist eine Attrappe; die Pausen sind im Test 0 ms (retryDelaysMs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const key = {
  type: 'service_account',
  client_id: '100000000000000000009',
  client_email: 'jobs@test-projekt.iam.gserviceaccount.com',
  private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
};
const laden = async (tag) => import(`../src/google-auth.js?retry=${tag}-${Date.now()}-${Math.random()}`);
const ok = () => ({ ok: true, status: 200, json: async () => ({ access_token: 'AT-ok', expires_in: 3600 }) });
const fehler = (status, error, description) => ({ ok: false, status, json: async () => ({ error, ...(description ? { error_description: description } : {}) }) });
const keinJson = (status) => ({ ok: false, status, json: async () => { throw new SyntaxError('Unexpected token <'); } });
const netz = (code) => { const e = new TypeError('fetch failed'); e.cause = { code, message: code }; return e; };

/** Antwortet der Reihe nach mit den Einträgen; ein Error-Eintrag wird geworfen. */
function folge(...antworten) {
  let n = 0;
  const fetchImpl = async () => {
    const a = antworten[Math.min(n++, antworten.length - 1)];
    if (a instanceof Error) throw a;
    return a;
  };
  return { fetchImpl, anzahl: () => n };
}
const p = { sub: 'a@example.org', scopes: ['https://www.googleapis.com/auth/gmail.readonly'], retryDelaysMs: [0, 0] };

test('internal_failure, dann Erfolg → Token nach dem zweiten Versuch', async () => {
  const { getDelegatedToken } = await laden('if');
  const f = folge(fehler(500, 'internal_failure'), ok());
  assert.equal(await getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }), 'AT-ok');
  assert.equal(f.anzahl(), 2);
});

test('internal_failure auch mit HTTP 400 gilt als vorübergehend', async () => {
  const { getDelegatedToken } = await laden('if400');
  const f = folge(fehler(400, 'internal_failure'), ok());
  assert.equal(await getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }), 'AT-ok');
  assert.equal(f.anzahl(), 2);
});

test('HTTP 503 ohne JSON und 429 → weitere Versuche', async () => {
  const { getServiceAccountToken } = await laden('5xx');
  const f = folge(keinJson(503), fehler(429, 'rate_limit_exceeded'), ok());
  assert.equal(await getServiceAccountToken({ key, scopes: ['https://www.googleapis.com/auth/spreadsheets'], retryDelaysMs: [0, 0], fetchImpl: f.fetchImpl }), 'AT-ok');
  assert.equal(f.anzahl(), 3);
});

test('Netzfehler (ECONNRESET, Zeitlimit), dann Erfolg', async () => {
  const { getDelegatedToken } = await laden('netz');
  const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  const f = folge(netz('ECONNRESET'), timeout, ok());
  assert.equal(await getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }), 'AT-ok');
  assert.equal(f.anzahl(), 3);
});

test('dreimal internal_failure → Abbruch nach 3 Versuchen, Meldung nennt den Grund', async () => {
  const { getDelegatedToken } = await laden('drei');
  const f = folge(fehler(500, 'internal_failure'));
  await assert.rejects(getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }),
    (e) => /Google-Dienstkonto-Anmeldung fehlgeschlagen: internal_failure/.test(e.message) && /3 Versuche/.test(e.message));
  assert.equal(f.anzahl(), 3);
});

test('dauerhafte Fehler (invalid_grant, Redirect) → sofort Abbruch, ein Versuch', async () => {
  const { getDelegatedToken } = await laden('dauer');
  const f = folge(fehler(400, 'invalid_grant', 'Invalid JWT Signature.'));
  await assert.rejects(getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }), /fehlgeschlagen: invalid_grant/);
  assert.equal(f.anzahl(), 1);
  const umleitung = new TypeError('fetch failed'); umleitung.cause = { message: 'unexpected redirect' };
  const g = folge(umleitung);
  await assert.rejects(getDelegatedToken({ key, ...p, fetchImpl: g.fetchImpl }), /Redirect/);
  assert.equal(g.anzahl(), 1);
});

test('server_error und temporarily_unavailable (wie Googles Bibliothek) → weitere Versuche', async () => {
  const { getDelegatedToken } = await laden('google-liste');
  const f = folge(fehler(400, 'server_error'), fehler(400, 'temporarily_unavailable'), ok());
  assert.equal(await getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }), 'AT-ok');
  assert.equal(f.anzahl(), 3);
});

test('unauthorized_client → kein zweiter Versuch (laut Google-Doku Konfigurationsfehler), Meldung wie bisher', async () => {
  const { getDelegatedToken } = await laden('unauth');
  const f = folge(fehler(401, 'unauthorized_client', 'Client is unauthorized to retrieve access tokens using this method.'), ok());
  await assert.rejects(getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }),
    (e) => /^Google-Dienstkonto-Anmeldung fehlgeschlagen: unauthorized_client/.test(e.message) && !/Versuche/.test(e.message));
  assert.equal(f.anzahl(), 1);
});

test('Pausen: Standard 1 s und 3 s', async () => {
  const { TOKEN_RETRY_DELAYS_MS } = await laden('pausen');
  assert.deepEqual(TOKEN_RETRY_DELAYS_MS, [1000, 3000]);
});

test('retryDelaysMs: [] → ein Versuch, Meldung wörtlich wie bisher; riesige Liste → höchstens 6 Versuche', async () => {
  const { getDelegatedToken } = await laden('leer');
  const f = folge(fehler(500, 'internal_failure'));
  await assert.rejects(getDelegatedToken({ key, ...p, retryDelaysMs: [], fetchImpl: f.fetchImpl }),
    (e) => e.message === 'Google-Dienstkonto-Anmeldung fehlgeschlagen: internal_failure');
  assert.equal(f.anzahl(), 1);
  const g = folge(fehler(500, 'internal_failure'));
  await assert.rejects(getDelegatedToken({ key, ...p, retryDelaysMs: new Array(1000).fill(0), fetchImpl: g.fetchImpl }), /6 Versuche/);
  assert.equal(g.anzahl(), 6);
});

test('200 ohne access_token → kein zweiter Versuch; erst vorübergehend, dann dauerhaft → „(2 Versuche)“', async () => {
  const { getDelegatedToken } = await laden('200leer');
  const f = folge({ ok: true, status: 200, json: async () => ({ expires_in: 3600 }) }, ok());
  await assert.rejects(getDelegatedToken({ key, ...p, fetchImpl: f.fetchImpl }), /ohne gültiges access_token/);
  assert.equal(f.anzahl(), 1);
  const g = folge(fehler(500, 'internal_failure'), fehler(400, 'invalid_grant'));
  await assert.rejects(getDelegatedToken({ key, ...p, fetchImpl: g.fetchImpl }), /fehlgeschlagen: invalid_grant \(2 Versuche\)$/);
  assert.equal(g.anzahl(), 2);
});
