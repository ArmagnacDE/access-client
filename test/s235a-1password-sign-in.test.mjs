// S235a „Sicherheitsmail von 1Password sperren“: Die Login-Warnung von 1Password an mail@armagnac.de traf kein Merkmal
// („New 1Password sign-in alert“: „new sign-in“ greift nicht, weil „1Password“ dazwischen steht). Betreff und Absender
// nur aus Metadaten (From/Subject, format=metadata), Stand 29.11.2026; Namen in Betreffen maskiert.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isSecurityMail, SECURITY_SUBJECTS, SUBJECT_QUERIES, SUBJECT_QUERY } from '../src/security-mail.js';

const ALARM = 'New 1Password sign-in alert';

test('S235a: Login-Warnung von 1Password trifft ein Merkmal (beide Absender)', () => {
  assert.equal(isSecurityMail({ from: '1Password <accounts@1password.eu>', subject: ALARM }), true);
  assert.equal(isSecurityMail({ from: '1Password <hello@1password.com>', subject: ALARM }), true);
  // trifft über den Betreff, nicht über den Absender (der schickt auch andere Mails)
  assert.equal(isSecurityMail({ from: 'x@example.com', subject: ALARM }), true);
});

test('S235a: übrige Mails derselben Absender bleiben lesbar', () => {
  for (const [from, subject] of [
    ['1Password <accounts@1password.eu>', 'Confirm A. B. (Distilled Grapes e.K.) - 1Password'],
    ['1Password <hello@1password.eu>', 'We’ve received your request for help with 1Password'],
    ['1Password <hello@1password.com>', 'Your 1Password Families subscription has been canceled.'],
    ['1Password <hello@info.1password.com>', 'An update on a recent 1Password security incident. Your vaults and secrets were not accessed and remain secure.'],
    ['1Password <no-reply@info.1password.com>', 'Welcome to 1Password'],
    ['support@1password.com', 'Re: 1Password Support Request 000000'],
  ]) assert.equal(isSecurityMail({ from, subject }), false, subject);
});

test('S235a: neue Phrase steht am Ende, nur der letzte Filter ändert sich', () => {
  assert.equal(SECURITY_SUBJECTS.at(-1), 'sign-in alert');
  assert.ok(SUBJECT_QUERIES.at(-1).includes('"sign-in alert"'));
  assert.ok(SUBJECT_QUERIES.slice(0, -1).every((q) => !q.includes('"sign-in alert"')));
  assert.ok(SUBJECT_QUERY.includes('"sign-in alert"'));
});
