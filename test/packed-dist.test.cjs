const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { npm } = require('../scripts/release-tools.cjs');

describe('Core npm archive', () => {
  it('ships compiled modules only for current sources and the generated ESM entry', () => {
    const root = path.resolve(__dirname, '..');
    const [archive] = JSON.parse(
      npm(['pack', '--dry-run', '--ignore-scripts', '--json'], root, { capture: true }),
    );
    for (const { path: file } of archive.files) {
      if (!file.startsWith('dist/') || ['dist/index.mjs', 'dist/index.d.mts'].includes(file))
        continue;
      const source = file.slice(5).replace(/(?:\.js(?:\.map)?|\.d\.ts)$/, '.ts');
      assert.ok(fs.existsSync(path.join(root, 'src', source)), 'Stale build output: ' + file);
    }
  });
});
