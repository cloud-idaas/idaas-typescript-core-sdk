const assert = require('node:assert/strict');
const { changedCoverage } = require('../scripts/check-changed-coverage.cjs');

describe('changed source line coverage', () => {
  const diff = '+++ b/src/provider.ts\n@@ -3,0 +4,3 @@\n@@ -10 +13 @@';
  it('counts new executable lines, including uncovered statements, across hunks', () => {
    const lcov = 'SF:src/provider.ts\nDA:1,1\nDA:4,1\nDA:6,0\nDA:13,2\nend_of_record';
    assert.deepEqual(changedCoverage(diff, lcov), { covered: 2, total: 3 });
  });
  it('rejects a missing report for changed source and ignores deleted lines', () => {
    assert.throws(() => changedCoverage(diff, ''), /Missing coverage/);
    assert.deepEqual(changedCoverage('+++ /dev/null\n@@ -1,3 +0,0 @@', ''), {
      covered: 0,
      total: 0,
    });
  });
});
