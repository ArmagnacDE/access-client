// Kopfzeilen aus dem Rohinhalt eines Entwurfs (src/mail/mime-head.js). Alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import { rawHeaders } from '../src/mail/mime-head.js';

const kopf = (zeilen, rumpf = 'Text') => Object.fromEntries(rawHeaders(Buffer.from(`${zeilen.join('\r\n')}\r\n\r\n${rumpf}`).toString('base64url')).map((h) => [h.name, h.value]));

test('rawHeaders: gefaltet, kodierte Wörter (B und Q), Zeichen über zwei Wörter verteilt, rohes UTF-8; der Text zählt nicht', () => {
  assert.deepEqual(kopf([
    'To: =?UTF-8?Q?M=C3=BCller,_J=C3=B6rg?= <a@b.example>,',
    ' "Doe, Jane" <c@d.example>',
    'Cc: Frau =?iso-8859-1?q?M=FCller?= <e@f.example>',
    'Subject: Re: =?UTF-8?B?w4Rw?=',
    ' =?UTF-8?B?ZmVs?= und Birnen',
    'X-Geteilt: =?UTF-8?B?w4==?= =?UTF-8?B?hA==?=',
    'X-Roh: Käse',
  ], 'Subject: aus dem Text\r\n\r\nTo: x'), {
    To: 'Müller, Jörg <a@b.example>, "Doe, Jane" <c@d.example>',
    Cc: 'Frau Müller <e@f.example>',
    Subject: 'Re: Äpfel und Birnen',
    'X-Geteilt': 'Ä',
    'X-Roh': 'Käse',
  });
});

test('rawHeaders: unbekannter Zeichensatz bleibt, wie er dasteht; Latin-1-Bytes lesbar; ohne Kopfzeilen leer', () => {
  assert.equal(kopf(['Subject: =?x-gibt-es-nicht?B?QQ==?=']).Subject, '=?x-gibt-es-nicht?B?QQ==?=');
  assert.equal(rawHeaders(Buffer.from('Subject: K\xe4se\r\n\r\nx', 'latin1').toString('base64url'))[0].value, 'Käse');
  assert.deepEqual(rawHeaders(''), []);
});
