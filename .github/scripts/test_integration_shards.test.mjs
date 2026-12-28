// Synthetic acceptance tests for integration test sharding; no database or network required.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  assignShards,
  classOfTestName,
  loadWeights,
  parseDiscoveredTests,
  selectShards,
} from './run_integration_shards.mjs';

const VERIFY = fileURLToPath(new URL('./verify_integration_shards.mjs', import.meta.url));
const NS = 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010';

function escapeXml(value) {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;')
    .replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function trx(cases) {
  const definitions = cases.map((item, index) =>
    `<UnitTest name="${escapeXml(item.name)}" id="id-${index}">`
    + `<TestMethod className="${escapeXml(item.className)}" name="${escapeXml(item.name)}" />`
    + '</UnitTest>').join('');
  const passed = cases.filter((item) => item.outcome === 'Passed').length;
  const skipped = cases.filter((item) => item.outcome === 'NotExecuted').length;
  const outcome = cases.some((item) => item.outcome === 'Failed') ? 'Failed' : 'Completed';
  const results = cases.map((item, index) =>
    `<UnitTestResult testName="${escapeXml(item.name)}" testId="id-${index}" `
    + `outcome="${escapeXml(item.outcome)}" duration="00:00:01" />`).join('');
  return `<?xml version="1.0" encoding="utf-8"?><TestRun xmlns="${NS}">`
    + `<Results>${results}</Results>`
    + `<TestDefinitions>${definitions}</TestDefinitions>`
    + `<ResultSummary outcome="${outcome}"><Counters total="${cases.length}" `
    + `executed="${passed}" passed="${passed}" failed="0" notExecuted="${skipped}" `
    + 'error="0" timeout="0" warning="0" /></ResultSummary></TestRun>';
}

function coverage() {
  return '<?xml version="1.0" encoding="utf-8"?>'
    + '<coverage line-rate="0.75" branch-rate="0.5" lines-valid="10" lines-covered="7" '
    + 'branches-valid="4" branches-covered="2"></coverage>';
}

function makeReport(shards, options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'signacore-shards-'));
  for (const [position, cases] of shards.entries()) {
    const directory = path.join(root, `integration-shard-${position + 1}`);
    if (options.omitDirectories?.includes(position + 1)) {
      continue;
    }
    fs.mkdirSync(directory, { recursive: true });
    if (!options.omitReports?.includes(position + 1)) {
      fs.writeFileSync(path.join(directory, 'signacore-integration.trx'), trx(cases));
    }
    if (!options.omitCoverage?.includes(position + 1)) {
      fs.writeFileSync(path.join(directory, 'signacore-integration.cobertura.xml'), coverage());
    }
  }
  return root;
}

function runVerifier(root, shards, total, executed, skipped) {
  return spawnSync(process.execPath, [
    VERIFY, root,
    '--shards', String(shards),
    '--expected-total', String(total),
    '--expected-executed', String(executed),
    '--expected-skipped', String(skipped),
  ], { encoding: 'utf8' });
}

test('shard assignment is deterministic, complete and count-balanced', () => {
  const tests = [
    ...Array.from({ length: 5 }, (_, index) => `Ns.Alpha.Test${index}`),
    ...Array.from({ length: 3 }, (_, index) => `Ns.Beta.Test${index}`),
    ...Array.from({ length: 2 }, (_, index) => `Ns.Gamma.Test${index}`),
    'Ns.Delta.Test(useBearer: False)',
  ];
  const first = assignShards(tests, 2);
  const second = assignShards(tests, 2);
  assert.deepEqual(first, second);
  assert.equal(first.length, 2);
  const assigned = first.flatMap((shard) => shard.classes);
  assert.equal(new Set(assigned).size, assigned.length);
  assert.deepEqual(assigned.sort(), ['Ns.Alpha', 'Ns.Beta', 'Ns.Delta', 'Ns.Gamma']);
  assert.equal(first.reduce((sum, shard) => sum + shard.testCount, 0), tests.length);
  assert.equal(Math.max(...first.map((shard) => shard.testCount))
    - Math.min(...first.map((shard) => shard.testCount)) <= 1, true);
  assert.throws(() => assignShards(['Ns.Only.One'], 2));
});

test('weighted assignment balances recorded class durations', () => {
  const tests = [
    ...Array.from({ length: 6 }, (_, index) => `Ns.Alpha.Test${index}`),
    ...Array.from({ length: 10 }, (_, index) => `Ns.Beta.Test${index}`),
    ...Array.from({ length: 10 }, (_, index) => `Ns.Gamma.Test${index}`),
    ...Array.from({ length: 10 }, (_, index) => `Ns.Delta.Test${index}`),
  ];
  const weights = {
    classes: { 'Ns.Alpha': 4000, 'Ns.Beta': 1000, 'Ns.Gamma': 1000, 'Ns.Delta': 1000 },
  };
  const first = assignShards(tests, 2, weights);
  const second = assignShards(tests, 2, weights);
  assert.deepEqual(first, second);
  assert.deepEqual(first.map((shard) => shard.classes.length).sort(), [1, 3]);
  assert.deepEqual(first.map((shard) => shard.weight).sort((a, b) => a - b), [3000, 4000]);
  assert.equal(first.reduce((sum, shard) => sum + shard.testCount, 0), tests.length);
  assert.equal(new Set(first.flatMap((shard) => shard.classes)).size, 4);

  const fallback = assignShards(tests, 2, {
    classes: { 'Ns.Alpha': 1000, 'Ns.Beta': 1000, 'Ns.Gamma': 1000 },
  });
  assert.equal(fallback.reduce((sum, shard) => sum + shard.weight, 0), 8000);
  assert.throws(() => assignShards(tests, 2, { classes: { 'Ns.Alpha': -1 } }));
  assert.throws(() => assignShards(tests, 2, { wrong: {} }));
});

test('checked-in integration weights parse as non-negative class durations', () => {
  const weights = loadWeights(
    fileURLToPath(new URL('./integration-test-weights.json', import.meta.url)));
  const entries = Object.entries(weights.classes);
  assert.equal(entries.length > 100, true);
  for (const [className, value] of entries) {
    assert.match(className, /^SignaCore\./);
    assert.equal(Number.isInteger(value), true);
    assert.equal(value >= 0, true);
  }
  assert.equal(assignShards(['Ns.A.One', 'Ns.B.Two'], 2, weights).length, 2);
});

test('single shard selection runs only the requested shard', () => {
  const tests = [
    ...Array.from({ length: 3 }, (_, index) => `Ns.Alpha.Test${index}`),
    ...Array.from({ length: 2 }, (_, index) => `Ns.Beta.Test${index}`),
  ];
  const shards = assignShards(tests, 2);
  const all = selectShards(shards, null);
  assert.deepEqual(all.map((entry) => entry.index), [1, 2]);
  assert.deepEqual(all.map((entry) => entry.shard), shards);
  const selected = selectShards(shards, 2);
  assert.equal(selected.length, 1);
  assert.equal(selected[0].index, 2);
  assert.deepEqual(selected[0].shard, shards[1]);
  assert.throws(() => selectShards(shards, 0));
  assert.throws(() => selectShards(shards, 3));
  assert.throws(() => selectShards(shards, 1.5));
});

test('discovery parsing ignores banners and rejects empty or duplicate input', () => {
  const output = [
    'The following Tests are available:',
    '',
    '  SignaCore.Tests.Integration.Alpha.Method(useBearer: False)',
    '  SignaCore.Tests.Integration.Beta.Method',
    '',
    'Test run summary: 2 tests',
  ].join('\n');
  assert.deepEqual(parseDiscoveredTests(output), [
    'SignaCore.Tests.Integration.Alpha.Method(useBearer: False)',
    'SignaCore.Tests.Integration.Beta.Method',
  ]);
  assert.throws(() => parseDiscoveredTests('no tests here'));
  assert.throws(() => parseDiscoveredTests(
    '  SignaCore.Tests.Integration.Alpha.Method\n  SignaCore.Tests.Integration.Alpha.Method'));
});

test('class extraction strips theory arguments and the method name', () => {
  assert.equal(
    classOfTestName('SignaCore.Tests.Integration.Alpha.Method(useBearer: False)'),
    'SignaCore.Tests.Integration.Alpha');
  assert.throws(() => classOfTestName('NoNamespaceMethod'));
});

test('complete passing shards verify against the expected totals', () => {
  const root = makeReport([
    [
      { className: 'Ns.A', name: 'Ns.A.One', outcome: 'Passed' },
      { className: 'Ns.A', name: 'Ns.A.Two', outcome: 'NotExecuted' },
    ],
    [
      { className: 'Ns.B', name: 'Ns.B.One', outcome: 'Passed' },
    ],
  ]);
  assert.equal(fs.existsSync(root), true);
  const result = runVerifier(root, 2, 3, 2, 1);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Integration shards: shards=2 total=3 executed=2 skipped=1 status=passed/);
  assert.doesNotMatch(result.stdout + result.stderr, /Traceback/);
});

test('missing shard, report or coverage fails', () => {
  const cases = [[{ className: 'Ns.A', name: 'Ns.A.One', outcome: 'Passed' }]];
  for (const options of [
    { omitDirectories: [1] },
    { omitReports: [1] },
    { omitCoverage: [1] },
  ]) {
    const root = makeReport(cases, options);
    const result = runVerifier(root, 1, 1, 1, 0);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Integration shards: status=invalid/);
  }
});

test('duplicate test names across shards fail', () => {
  const duplicate = { className: 'Ns.A', name: 'Ns.A.Same', outcome: 'Passed' };
  const root = makeReport([[duplicate], [duplicate]]);
  const result = runVerifier(root, 2, 2, 2, 0);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Integration shards: status=invalid/);
});

test('expected baseline mismatches fail with the actual totals', () => {
  const root = makeReport([[
    { className: 'Ns.A', name: 'Ns.A.One', outcome: 'Passed' },
    { className: 'Ns.A', name: 'Ns.A.Two', outcome: 'NotExecuted' },
  ]]);
  const result = runVerifier(root, 1, 2, 2, 0);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /status=invalid/);
});

test('failed outcomes, incomplete definitions and bad counters fail', () => {
  const base = [{ className: 'Ns.A', name: 'Ns.A.One', outcome: 'Passed' }];
  const failedReport = trx([{ ...base[0], outcome: 'Failed' }]);
  const incomplete = trx(base).replace(/<UnitTestResult[^>]*\/>/, '');
  const badCounters = trx(base).replace('executed="1"', 'executed="2"');
  const badSummary = trx(base).replace('outcome="Completed"', 'outcome="Failed"');
  for (const report of [failedReport, incomplete, badCounters, badSummary]) {
    const root = makeReport([base]);
    fs.writeFileSync(
      path.join(root, 'integration-shard-1', 'signacore-integration.trx'), report);
    const result = runVerifier(root, 1, 1, 1, 0);
    assert.notEqual(result.status, 0);
  }
});

test('truncated or mismatched XML fails', () => {
  const base = [{ className: 'Ns.A', name: 'Ns.A.One', outcome: 'Passed' }];
  const validTrx = trx(base);
  const validCoverage = coverage();
  const truncatedTrx = validTrx.slice(0, validTrx.indexOf('</ResultSummary>'));
  const mismatchedTrx = validTrx.replace('</TestRun>', '</NotTestRun>');
  const truncatedCoverage = validCoverage.slice(0, validCoverage.indexOf('>') + 1);
  const mismatchedCoverage = validCoverage.replace('</coverage>', '</other>');
  for (const [trxText, coverageText] of [
    [truncatedTrx, validCoverage],
    [mismatchedTrx, validCoverage],
    [validTrx, truncatedCoverage],
    [validTrx, mismatchedCoverage],
  ]) {
    const root = makeReport([base]);
    const directory = path.join(root, 'integration-shard-1');
    fs.writeFileSync(path.join(directory, 'signacore-integration.trx'), trxText);
    fs.writeFileSync(
      path.join(directory, 'signacore-integration.cobertura.xml'), coverageText);
    const result = runVerifier(root, 1, 1, 1, 0);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Integration shards: status=invalid/);
  }
});

test('invalid reports never echo raw values or stack traces', () => {
  const canary = 'SYNTHETIC_SECRET_VALUE';
  const root = makeReport([[]]);
  fs.writeFileSync(
    path.join(root, 'integration-shard-1', 'signacore-integration.trx'),
    `<TestRun xmlns="${NS}"><broken ${canary}/></TestRun>`);
  const result = runVerifier(root, 1, 1, 1, 0);
  assert.notEqual(result.status, 0);
  assert.doesNotMatch(result.stdout + result.stderr, new RegExp(canary));
  assert.doesNotMatch(result.stdout + result.stderr, /at .*verify_integration_shards/);
});
