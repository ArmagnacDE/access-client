#!/usr/bin/env node
// mail-draft-service: Mail-Entwurfsdienst (S560), kennt Lesen und Entwürfe, kein Senden. Start nur als systemd-Dienst
// (Unraid mail-draft-service/); Aufbau src/mail-service/main.js.
import { startMailService } from '../src/mail-service/main.js';

try {
  await startMailService();
} catch (e) {
  process.stderr.write(`${String(e?.message ?? e).slice(0, 300)}\n`);
  process.exit(1);
}
