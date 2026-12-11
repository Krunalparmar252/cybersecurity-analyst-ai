import { execSync } from 'child_process';

const MARKETING_BUDGET_KB = 220;
const APP_BUDGET_KB = 150;

const MARKETING_ROUTES = new Set(['/', '/architecture']);
const APP_ROUTES = [
  '/dashboard',
  '/findings',
  '/findings/[id]',
  '/reports',
  '/scan/[id]',
  '/scan/new',
  '/settings',
  '/traffic',
];

console.log('Running bundle size regression test...');
const output = execSync('npm run build', { encoding: 'utf-8' });

let failed = false;
const lines = output.split(/\r?\n/);

for (const route of [...MARKETING_ROUTES, ...APP_ROUTES]) {
  const escaped = route.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(`\\s${escaped}\\s+[\\d.]+\\s+(?:kB|B)\\s+([\\d.]+)\\s+kB`);
  const line = lines.find((l) => regex.test(l));
  if (!line) {
    console.error(`Could not parse First Load JS for route ${route}`);
    failed = true;
    continue;
  }
  const firstLoadKb = parseFloat(line.match(regex)[1]);
  const budget = MARKETING_ROUTES.has(route) ? MARKETING_BUDGET_KB : APP_BUDGET_KB;
  const status = firstLoadKb <= budget ? 'PASS' : 'FAIL';
  console.log(`${status}: ${route} First Load JS = ${firstLoadKb} kB (Budget: <= ${budget} kB)`);
  if (firstLoadKb > budget) {
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}
