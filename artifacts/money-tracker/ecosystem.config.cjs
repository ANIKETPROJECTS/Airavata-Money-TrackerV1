const path = require('node:path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '.env') });

module.exports = {
  apps: [{
    name: 'airavata-management-software',
    script: 'server.js',
    cwd: __dirname,
    instances: 1,
    exec_mode: 'fork',
    watch: false,
    autorestart: true,
    kill_timeout: 10000,
    env: {
      NODE_ENV: 'production',
      PORT: '3021',
      MONGODB_URI: process.env.MONGODB_URI,
      TRACKER_USER_ID: process.env.TRACKER_USER_ID,
      TRACKER_PASSWORD: process.env.TRACKER_PASSWORD,
      SESSION_SECRET: process.env.SESSION_SECRET,
      CREDENTIALS_VAULT_PASSWORD: process.env.CREDENTIALS_VAULT_PASSWORD,
      VAPID_SUBJECT: process.env.VAPID_SUBJECT,
      VAPID_PUBLIC_KEY: process.env.VAPID_PUBLIC_KEY,
      VAPID_PRIVATE_KEY: process.env.VAPID_PRIVATE_KEY
    }
  }]
};
