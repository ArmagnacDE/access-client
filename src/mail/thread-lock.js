// Sperre je Postfach und Verlauf auf diesem Rechner (Codex PR #23, Punkt 4): Zwischen „liegt schon ein Entwurf im
// Verlauf?“ und dem Schreiben darf kein zweiter Aufruf dasselbe prüfen, sonst entstehen zwei Entwürfe. Die Gmail-API hat
// dafür keine Vorbedingung.
//
// Umsetzung: ein abstrakter Unix-Socket (Linux, Name beginnt mit \0). Der Kernel vergibt den Namen genau einmal und gibt
// ihn mit dem Ende des Prozesses frei, auch nach SIGKILL; es bleibt also keine verwaiste Sperre und keine Datei liegen.
// Grenze: gilt nur im selben Netzwerk-Namensraum, also je Rechner bzw. je Container.

import { createHash } from 'node:crypto';
import { createServer } from 'node:net';
import { AccessReadError } from '../read/accounts.js';

/**
 * Sperre nehmen, ohne zu warten. Belegt oder nicht möglich: Fehler, bevor etwas geschrieben ist.
 * @returns {Promise<() => Promise<void>>} Freigabe
 */
export async function lockThread({ mailbox, threadId }) {
  // Der Name trägt nur einen Hash: abstrakte Sockets sieht jeder Benutzer des Rechners (/proc/net/unix)
  const name = createHash('sha256').update(`${String(mailbox).toLowerCase()}\0${threadId}`).digest('hex').slice(0, 40);
  const server = createServer((c) => c.destroy());
  try {
    await new Promise((ok, fehler) => {
      server.once('error', fehler);
      server.listen({ path: `\0access-mail-${name}`, exclusive: true }, ok);
    });
  } catch (e) {
    throw new AccessReadError(e?.code === 'EADDRINUSE'
      ? 'Für diesen Verlauf läuft gerade ein anderer Aufruf; nichts geschrieben. Später noch einmal versuchen'
      : `Sperre für den Verlauf nicht möglich (${e?.code ?? 'Fehler'}); nichts geschrieben`);
  }
  server.unref();
  return () => new Promise((ok) => { server.close(() => ok()); });
}
