// src/sheets.js getSheetMeta: nur GET mit festen fields, Treffer per exaktem Titel, Schutzbereiche als Liste. Ohne Netz.
import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.GOOGLE_OAUTH_CLIENT_ID = 'cid';
process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'csec';
process.env.GOOGLE_OAUTH_REFRESH_TOKEN = 'rt';
delete process.env.GOOGLE_SERVICE_ACCOUNT_FILE;
let antwort;
const calls = [];
globalThis.fetch = async (url, o = {}) => {
  if (String(url).startsWith('https://oauth2.googleapis.com/token')) return { ok: true, json: async () => ({ access_token: 'AT', expires_in: 3600 }) };
  calls.push({ url: String(url), method: o.method });
  return { ok: antwort.ok ?? true, status: antwort.status ?? 200, json: async () => antwort.json };
};
const { getSheetMeta } = await import('../src/sheets.js');

test('getSheetMeta: GET mit fields, Treffer per Titel, Schutz als Liste', async () => {
  antwort = { json: { sheets: [
    { properties: { sheetId: 1, title: 'A' }, protectedRanges: [{ protectedRangeId: 9 }] },
    { properties: { sheetId: 2, title: 'B', gridProperties: { rowCount: 50, frozenRowCount: 1 } }, protectedRanges: [{ protectedRangeId: 5, description: 'x' }] },
  ] } };
  const m = await getSheetMeta('S', 'B');
  assert.equal(m.properties.sheetId, 2);
  assert.equal(m.properties.gridProperties.frozenRowCount, 1);
  assert.deepEqual(m.protectedRanges, [{ protectedRangeId: 5, description: 'x' }]);
  assert.equal(calls[0].method, undefined);
  assert.match(calls[0].url, /\/S\?fields=sheets\(properties\(sheetId,title,gridProperties\),protectedRanges\(/);
});

test('getSheetMeta: ohne Schutz leere Liste; unbekannter Tab und API-Fehler → Fehler', async () => {
  antwort = { json: { sheets: [{ properties: { sheetId: 3, title: 'C' } }] } };
  assert.deepEqual((await getSheetMeta('S', 'C')).protectedRanges, []);
  await assert.rejects(getSheetMeta('S', 'X'), /nicht gefunden/);
  antwort = { ok: false, status: 403, json: { error: { code: 403 } } };
  await assert.rejects(getSheetMeta('S', 'C'), /Sheets API 403/);
});
