const { spawnSync } = require('node:child_process');

const commandHints = [
  process.env.npm_config_user_agent || '',
  process.env.npm_execpath || ''
];
const usePnpm = commandHints.some(value => value.startsWith('pnpm/') || value.includes('/pnpm/'));
const packageManager = usePnpm ? 'pnpm' : 'npm';
const script = usePnpm ? 'build:workspace' : 'build:money-tracker';
const result = spawnSync(packageManager, ['run', script], { stdio: 'inherit' });

if (result.error) {
  process.stderr.write(`Could not start ${packageManager} to run ${script}.\n`);
  process.exitCode = 1;
} else {
  process.exitCode = result.status ?? 1;
}
