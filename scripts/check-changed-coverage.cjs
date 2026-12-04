const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

function changedCoverage(diff, lcov) {
  const ranges = new Map();
  let file;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) {
      file = line.startsWith('+++ b/src/') ? line.slice(6) : undefined;
      if (file) ranges.set(file, []);
    } else if (file && line.startsWith('@@ ')) {
      const [, first, count = '1'] = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
      ranges.get(file).push([Number(first), Number(first) + Number(count)]);
    }
  }
  let total = 0;
  let covered = 0;
  const seen = new Set();
  for (const line of lcov.split('\n')) {
    if (line.startsWith('SF:')) {
      file = line.slice(3).trim();
      seen.add(file);
    } else if (line.startsWith('DA:') && ranges.has(file)) {
      const [number, hits] = line.slice(3).split(',').map(Number);
      if (ranges.get(file).some(([first, end]) => number >= first && number < end)) {
        total++;
        if (hits > 0) covered++;
      }
    }
  }
  for (const [name, hunks] of ranges) {
    if (hunks.some(([first, end]) => first < end) && !seen.has(name))
      throw new Error('Missing coverage for ' + name);
  }
  return { covered, total };
}

if (require.main === module) {
  const { COVERAGE_BASE: base, VALIDATION_OUT: out } = process.env;
  if (!/^[0-9a-f]{40}$/.test(base || '')) throw new Error('Invalid coverage base SHA');
  const { manifest } = JSON.parse(fs.readFileSync(path.join(out, 'latest.json'), 'utf8'));
  const report = path.join(
    path.dirname(manifest),
    'workspace',
    'idaas-typescript-core-sdk',
    'coverage',
    'lcov.info',
  );
  const diff = execFileSync(
    'git',
    ['diff', '--no-color', '--unified=0', base, 'HEAD', '--', 'src/**/*.ts', 'src/*.ts'],
    { encoding: 'utf8' },
  );
  const { covered, total } = changedCoverage(diff, fs.readFileSync(report, 'utf8'));
  console.log(`Changed executable lines covered: ${covered}/${total} (minimum 80%)`);
  if (covered * 100 < total * 80) process.exitCode = 1;
}

module.exports = { changedCoverage };
