import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const webPush = require('web-push');
const keys = webPush.generateVAPIDKeys();

process.stdout.write([
  'VAPID_SUBJECT=https://crm.airavatatechnologies.com',
  `VAPID_PUBLIC_KEY=${keys.publicKey}`,
  `VAPID_PRIVATE_KEY=${keys.privateKey}`
].join('\n') + '\n');
