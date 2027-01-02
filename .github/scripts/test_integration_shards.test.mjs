// Synthetic acceptance tests for integration sharding and cross-task coverage;
// no database, network or third-party modules required.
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
import {
  InvalidReport,
  assertInventoryMatches,
  canonicalTrxTestName,
  readTrx,
} from './verify_integration_shards.mjs';
import { writeProvenance } from './verification_provenance.mjs';

const VERIFY = fileURLToPath(new URL('./verify_integration_shards.mjs', import.meta.url));
const PROVENANCE = fileURLToPath(new URL('./verification_provenance.mjs', import.meta.url));
const NS = 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010';
const COMMIT = '0123456789abcdef0123456789abcdef01234567';
const RUN_ID = '987654321';

function escapeXml(value) {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;')
    .replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function trx(cases) {
  const xmlName = (value) => escapeXml(canonicalTrxTestName(value));
  const definitions = cases.map((item, index) =>
    '<UnitTest name="' + xmlName(item.name) + '" id="id-' + index + '">'
    + '<TestMethod className="' + escapeXml(item.className) + '" name="' + xmlName(item.name) + '" />'
    + '</UnitTest>').join('');
  const passed = cases.filter((item) => item.outcome === 'Passed').length;
  const skipped = cases.filter((item) => item.outcome === 'NotExecuted' || item.outcome === 'Skipped').length;
  const failed = cases.filter((item) => !['Passed', 'NotExecuted', 'Skipped'].includes(item.outcome)).length;
  const outcome = failed > 0 ? 'Failed' : 'Completed';
  const results = cases.map((item, index) =>
    '<UnitTestResult testName="' + xmlName(item.name) + '" testId="id-' + index + '" '
    + 'outcome="' + escapeXml(item.outcome) + '" duration="00:00:01" />').join('');
  return '<?xml version="1.0" encoding="utf-8"?><TestRun xmlns="' + NS + '">'
    + '<Results>' + results + '</Results>'
    + '<TestDefinitions>' + definitions + '</TestDefinitions>'
    + '<ResultSummary outcome="' + outcome + '"><Counters total="' + cases.length + '" '
    + 'executed="' + passed + '" passed="' + passed + '" failed="0" notExecuted="' + skipped + '" '
    + 'error="0" timeout="0" warning="0" /></ResultSummary></TestRun>';
}

function coverage() {
  return '<?xml version="1.0" encoding="utf-8"?>'
    + '<coverage line-rate="0.75" branch-rate="0.5" lines-valid="10" lines-covered="7" '
    + 'branches-valid="4" branches-covered="2"></coverage>';
}

function defaultFixture() {
  return {
    ordinary: [
      [
        { className: 'Ns.A', name: 'Ns.A.Pass', outcome: 'Passed' },
        { className: 'Ns.Pg', name: 'Ns.Pg.ContractA', outcome: 'NotExecuted' },
        { className: 'Ns.T', name: 'Ns.T.Theory(x: "a")', outcome: 'NotExecuted' },
        { className: 'Ns.T', name: 'Ns.T.Theory(x: "b")', outcome: 'NotExecuted' },
      ],
      [
        { className: 'Ns.B', name: 'Ns.B.Pass', outcome: 'Passed' },
        { className: 'Ns.Consul', name: 'Ns.Consul.AgentCase(reverse: True)', outcome: 'NotExecuted' },
        { className: 'Ns.Browser', name: 'Ns.Browser.RealChromium_Case', outcome: 'NotExecuted' },
      ],
    ],
    database: [
      [{ className: 'Ns.Pg', name: 'Ns.Pg.ContractA', outcome: 'Passed' }],
      [
        { className: 'Ns.T', name: 'Ns.T.Theory(x: "a")', outcome: 'Passed' },
        { className: 'Ns.T', name: 'Ns.T.Theory(x: "b")', outcome: 'Passed' },
        { className: 'Ns.X', name: 'Ns.X.ExtraDatabaseCase', outcome: 'Passed' },
      ],
    ],
    consul: [
      { className: 'Ns.Consul', name: 'Ns.Consul.AgentCase(reverse: True)', outcome: 'Passed' },
      { className: 'Ns.Consul', name: 'Ns.Consul.CanarySelfCheck', outcome: 'Passed' },
    ],
    browser: [
      { className: 'Ns.Browser', name: 'Ns.Browser.RealChromium_Case', outcome: 'Passed' },
    ],
    expected: { total: 7, executed: 2, skipped: 5 },
  };
}

function writeFixture(overrides = {}) {
  const base = defaultFixture();
  const ordinary = overrides.ordinary ?? base.ordinary;
  const database = overrides.database ?? base.database;
  const consul = overrides.consul ?? base.consul;
  const browser = overrides.browser ?? base.browser;
  const expected = overrides.expected ?? base.expected;
  const commit = overrides.commit ?? COMMIT;
  const runId = overrides.runId ?? RUN_ID;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'signacore-coverage-'));
  for (const [position, cases] of ordinary.entries()) {
    const dir = path.join(root, 'integration-shard-' + (position + 1));
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'signacore-integration.trx'), trx(cases));
    fs.writeFileSync(path.join(dir, 'signacore-integration.cobertura.xml'), coverage());
    fs.writeFileSync(path.join(dir, 'inventory.json'),
      JSON.stringify({ tests: cases.map((item) => item.name) }, null, 2));
    writeProvenance(dir, {
      kind: 'integration', shard: position + 1, shards: ordinary.length, commit, runId,
    });
  }
  const special = path.join(root, 'special');
  fs.mkdirSync(special, { recursive: true });
  for (const [position, cases] of database.entries()) {
    const dir = path.join(special, 'database-contract-shard-' + (position + 1));
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'signacore-database-contracts.trx'), trx(cases));
    fs.writeFileSync(path.join(dir, 'inventory.json'),
      JSON.stringify({ tests: cases.map((item) => item.name) }, null, 2));
    writeProvenance(dir, {
      kind: 'database-contract', shard: position + 1, shards: database.length, commit, runId,
    });
  }
  const consulDir = path.join(special, 'consul-acceptance-results');
  fs.mkdirSync(consulDir, { recursive: true });
  fs.writeFileSync(path.join(consulDir, 'consul-acceptance.trx'), trx(consul));
  writeProvenance(consulDir, { kind: 'consul-acceptance', commit, runId });
  const browserDir = path.join(special, 'browser-acceptance-results');
  fs.mkdirSync(browserDir, { recursive: true });
  fs.writeFileSync(path.join(browserDir, 'browser-acceptance.trx'), trx(browser));
  writeProvenance(browserDir, { kind: 'browser-acceptance', commit, runId });
  return {
    root,
    special,
    databaseRoot: special,
    consulDir,
    browserDir,
    consulReport: path.join(consulDir, 'consul-acceptance.trx'),
    browserReport: path.join(browserDir, 'browser-acceptance.trx'),
    expected,
    shards: ordinary.length,
    databaseShards: database.length,
    commit,
    runId,
  };
}

function runFixture(fixture, overrides = {}) {
  const expected = overrides.expected ?? fixture.expected;
  const args = [
    VERIFY, fixture.root,
    '--shards', String(overrides.shards ?? fixture.shards),
    '--expected-total', String(expected.total),
    '--expected-executed', String(expected.executed),
    '--expected-skipped', String(expected.skipped),
    '--database-reports', overrides.databaseRoot ?? fixture.databaseRoot,
    '--database-shards', String(overrides.databaseShards ?? fixture.databaseShards),
    '--consul-report', overrides.consulReport ?? fixture.consulReport,
    '--browser-report', overrides.browserReport ?? fixture.browserReport,
    '--expected-commit', overrides.expectedCommit ?? fixture.commit,
    '--expected-run-id', overrides.expectedRunId ?? fixture.runId,
  ];
  return spawnSync(process.execPath, args, { encoding: 'utf8' });
}

function shardDir(fixture, index) {
  return path.join(fixture.root, 'integration-shard-' + index);
}

function dbShardDir(fixture, index) {
  return path.join(fixture.special, 'database-contract-shard-' + index);
}

function setInventory(directory, tests) {
  fs.writeFileSync(path.join(directory, 'inventory.json'),
    JSON.stringify({ tests }, null, 2));
}

function setProvenance(directory, values) {
  const file = path.join(directory, 'provenance.json');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  Object.assign(data, values);
  fs.writeFileSync(file, JSON.stringify(data));
}

function expectInvalid(result) {
  assert.notEqual(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stderr, /Integration shards: status=invalid/);
  assert.doesNotMatch(result.stderr, /Traceback/);
}

test('shard assignment is deterministic, complete and count-balanced', () => {
  const tests = [
    ...Array.from({ length: 5 }, (_, index) => 'Ns.Alpha.Test' + index),
    ...Array.from({ length: 3 }, (_, index) => 'Ns.Beta.Test' + index),
    ...Array.from({ length: 2 }, (_, index) => 'Ns.Gamma.Test' + index),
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
    ...Array.from({ length: 6 }, (_, index) => 'Ns.Alpha.Test' + index),
    ...Array.from({ length: 10 }, (_, index) => 'Ns.Beta.Test' + index),
    ...Array.from({ length: 10 }, (_, index) => 'Ns.Gamma.Test' + index),
    ...Array.from({ length: 10 }, (_, index) => 'Ns.Delta.Test' + index),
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
    ...Array.from({ length: 3 }, (_, index) => 'Ns.Alpha.Test' + index),
    ...Array.from({ length: 2 }, (_, index) => 'Ns.Beta.Test' + index),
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

test('discovery inventory canonicalizes theory names and rejects missing or replaced cases', () => {
  assert.equal(canonicalTrxTestName('Ns.A.M(x: "a")'), 'Ns.A.M(x: \\"a\\")');
  assert.equal(canonicalTrxTestName('Ns.A.M(x: "a\\\\b")'), 'Ns.A.M(x: \\"a\\\\\\\\b\\")');
  const discovered = [
    'Ns.T.Theory(x: "a")',
    'Ns.T.Theory(x: "b")',
    'Ns.P.Theory(y: "two")',
  ];
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'signacore-inventory-'));
  const file = path.join(directory, 'inventory.trx');
  writeTrx(file, discovered.map((name) => ({
    className: 'Ns.T', name, outcome: 'Passed',
  })));
  const report = readTrx(file);
  assert.equal(assertInventoryMatches(report, discovered), true);
  assert.throws(() => assertInventoryMatches(report, discovered.slice(1)), InvalidReport);
  assert.throws(() => assertInventoryMatches(report,
    [...discovered.slice(0, 2), 'Ns.P.Theory(y: "other")']), InvalidReport);
  const duplicate = trx([
    { className: 'Ns.T', name: discovered[0], outcome: 'Passed' },
    { className: 'Ns.T', name: discovered[0], outcome: 'Passed' },
  ]);
  fs.writeFileSync(file, duplicate);
  assert.throws(() => readTrx(file), InvalidReport);
});

function writeTrx(file, cases) {
  fs.writeFileSync(file, trx(cases));
}

test('complete passing fixture verifies with cross-task coverage from all specialist jobs', () => {
  const fixture = writeFixture();
  const result = runFixture(fixture);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /Integration shards: shards=2 total=7 executed=2 skipped=5 status=passed/);
  assert.match(result.stdout, /database-contract-shard-1: total=1 executed=1 skipped=0 provenance=ok status=passed/);
  assert.match(result.stdout, /consul-acceptance: total=2 executed=2 skipped=0 provenance=ok status=passed/);
  assert.match(result.stdout, /browser-acceptance: total=1 executed=1 skipped=0 provenance=ok status=passed/);
  assert.match(result.stdout, /Cross-task coverage: skipped=5 covered=5 missing=0 database=3 consul=1 browser=1 status=passed/);
  assert.doesNotMatch(result.stdout + result.stderr, /Traceback/);
});

test('empty and non-executing reports fail closed', () => {
  const fixture = writeFixture();
  const trxPath = path.join(shardDir(fixture, 1), 'signacore-integration.trx');
  for (const raw of [
    '',
    '<?xml version="1.0" encoding="utf-8"?><TestRun xmlns="' + NS + '"></TestRun>',
    trx([]),
  ]) {
    fs.writeFileSync(trxPath, raw);
    expectInvalid(runFixture(fixture));
  }
  const fresh = writeFixture();
  fs.writeFileSync(fresh.consulReport, '');
  expectInvalid(runFixture(fresh));
  const fresh2 = writeFixture();
  fs.writeFileSync(fresh2.browserReport, trx([]));
  expectInvalid(runFixture(fresh2));
});

test('missing shard, report, coverage, provenance or specialist artifact fails', () => {
  const mutations = [
    (fixture) => fs.rmSync(shardDir(fixture, 2), { recursive: true, force: true }),
    (fixture) => fs.rmSync(path.join(shardDir(fixture, 1), 'signacore-integration.trx')),
    (fixture) => fs.rmSync(path.join(shardDir(fixture, 2), 'signacore-integration.cobertura.xml')),
    (fixture) => fs.rmSync(path.join(shardDir(fixture, 1), 'provenance.json')),
    (fixture) => fs.rmSync(path.join(shardDir(fixture, 1), 'inventory.json')),
    (fixture) => fs.writeFileSync(path.join(shardDir(fixture, 2), 'inventory.json'), '{"tests":[""]}'),
    (fixture) => fs.rmSync(dbShardDir(fixture, 2), { recursive: true, force: true }),
    (fixture) => fs.rmSync(path.join(dbShardDir(fixture, 1), 'signacore-database-contracts.trx')),
    (fixture) => fs.rmSync(path.join(dbShardDir(fixture, 2), 'provenance.json')),
    (fixture) => fs.rmSync(fixture.consulReport),
    (fixture) => fs.rmSync(fixture.browserReport),
    (fixture) => fs.rmSync(path.join(fixture.browserDir, 'provenance.json')),
  ];
  for (const mutate of mutations) {
    const fixture = writeFixture();
    mutate(fixture);
    expectInvalid(runFixture(fixture));
  }
});

test('inventory blocks missing or same-count replaced tests even when counts match', () => {
  const missingRow = writeFixture();
  writeTrx(path.join(shardDir(missingRow, 1), 'signacore-integration.trx'),
    defaultFixture().ordinary[0].slice(1));
  expectInvalid(runFixture(missingRow, { expected: { total: 6, executed: 2, skipped: 4 } }));

  const sameCount = writeFixture();
  const replaced = defaultFixture().ordinary[0].map((item) => ({ ...item }));
  replaced[1] = { className: 'Ns.Pg', name: 'Ns.Pg.OtherCase', outcome: 'NotExecuted' };
  writeTrx(path.join(shardDir(sameCount, 1), 'signacore-integration.trx'), replaced);
  expectInvalid(runFixture(sameCount));

  const databaseSameCount = writeFixture();
  const database = defaultFixture().database.map((cases) => cases.map((item) => ({ ...item })));
  database[0][0] = { className: 'Ns.X', name: 'Ns.X.OtherCase', outcome: 'Passed' };
  writeTrx(path.join(dbShardDir(databaseSameCount, 1), 'signacore-database-contracts.trx'), database[0]);
  expectInvalid(runFixture(databaseSameCount));
});

test('specialist shard layout rejects missing, duplicated or nested reports', () => {
  const fixture = writeFixture();
  const extra = path.join(dbShardDir(fixture, 1), 'nested');
  fs.mkdirSync(extra, { recursive: true });
  fs.copyFileSync(
    path.join(dbShardDir(fixture, 1), 'signacore-database-contracts.trx'),
    path.join(extra, 'signacore-database-contracts.trx'));
  expectInvalid(runFixture(fixture));

  const duplicate = writeFixture();
  fs.copyFileSync(duplicate.browserReport,
    path.join(duplicate.browserDir, 'browser-acceptance-copy.trx'));
  expectInvalid(runFixture(duplicate));

  const missingIndex = writeFixture();
  const renamed = path.join(missingIndex.special, 'database-contract-shard-3');
  fs.renameSync(dbShardDir(missingIndex, 2), renamed);
  expectInvalid(runFixture(missingIndex));
});

test('duplicate test identities across shards or within a report fail', () => {
  const crossShard = writeFixture({
    ordinary: [
      [{ className: 'Ns.A', name: 'Ns.A.Same', outcome: 'Passed' }],
      [{ className: 'Ns.A', name: 'Ns.A.Same', outcome: 'Passed' }],
    ],
    expected: { total: 2, executed: 2, skipped: 0 },
  });
  expectInvalid(runFixture(crossShard));

  const within = writeFixture();
  writeTrx(path.join(shardDir(within, 1), 'signacore-integration.trx'), [
    { className: 'Ns.A', name: 'Ns.A.Same', outcome: 'Passed' },
    { className: 'Ns.A', name: 'Ns.A.Same', outcome: 'Passed' },
  ]);
  expectInvalid(runFixture(within));

  const databaseDuplicate = writeFixture({
    database: [
      [{ className: 'Ns.Pg', name: 'Ns.Pg.ContractA', outcome: 'Passed' }],
      [{ className: 'Ns.Pg', name: 'Ns.Pg.ContractA', outcome: 'Passed' }],
    ],
  });
  expectInvalid(runFixture(databaseDuplicate));
});

test('expected baseline mismatches fail with the actual totals', () => {
  const fixture = writeFixture();
  const result = runFixture(fixture, { expected: { total: 7, executed: 3, skipped: 4 } });
  assert.equal(result.status, 1);
  assert.match(result.stdout, /Integration shards: shards=2 total=7 executed=2 skipped=5 status=invalid/);
});

test('failed outcomes, incomplete definitions and bad counters fail', () => {
  const fixture = writeFixture();
  const cases = defaultFixture().ordinary[0];
  const valid = trx(cases);
  const failedReport = trx([{ ...cases[0], outcome: 'Failed' }]);
  const incomplete = valid.replace(/<UnitTestResult[^>]*\/>/, '');
  const badCounters = valid.replace('<Counters total="4"', '<Counters total="5"');
  const badSummary = valid.replace('outcome="Completed"', 'outcome="Failed"');
  const trxPath = path.join(shardDir(fixture, 1), 'signacore-integration.trx');
  for (const report of [failedReport, incomplete, badCounters, badSummary]) {
    fs.writeFileSync(trxPath, report);
    expectInvalid(runFixture(fixture));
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
    const fixture = writeFixture();
    fs.writeFileSync(path.join(shardDir(fixture, 1), 'signacore-integration.trx'), trxText);
    fs.writeFileSync(path.join(shardDir(fixture, 1), 'signacore-integration.cobertura.xml'), coverageText);
    expectInvalid(runFixture(fixture));
  }
});

test('invalid reports never echo raw values or stack traces', () => {
  const canary = 'SYNTHETIC_SECRET_VALUE';
  const fixture = writeFixture();
  fs.writeFileSync(path.join(shardDir(fixture, 1), 'signacore-integration.trx'),
    '<TestRun xmlns="' + NS + '"><broken ' + canary + '/></TestRun>');
  const result = runFixture(fixture);
  expectInvalid(result);
  assert.doesNotMatch(result.stdout + result.stderr, new RegExp(canary));
  assert.doesNotMatch(result.stdout + result.stderr, /at .*verify_integration_shards/);
});

test('same totals with a different skipped or specialist object fail cross-task coverage', () => {
  const ordinary = defaultFixture().ordinary.map((cases) => cases.map((item) => ({ ...item })));
  ordinary[0][1] = { className: 'Ns.Pg', name: 'Ns.Pg.Uncovered', outcome: 'NotExecuted' };
  const replacedOrdinary = writeFixture({ ordinary });
  setInventory(shardDir(replacedOrdinary, 1), ordinary[0].map((item) => item.name));
  const result = runFixture(replacedOrdinary);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /Cross-task coverage: skipped=5 covered=4 missing=1 database=2 consul=1 browser=1 status=invalid/);

  const database = defaultFixture().database.map((cases) => cases.map((item) => ({ ...item })));
  database[0][0] = { className: 'Ns.X', name: 'Ns.X.ReplacedDatabaseCase', outcome: 'Passed' };
  const replacedSpecialist = writeFixture({ database });
  setInventory(dbShardDir(replacedSpecialist, 1), database[0].map((item) => item.name));
  const specialistResult = runFixture(replacedSpecialist);
  assert.equal(specialistResult.status, 1);
  assert.match(specialistResult.stdout, /Cross-task coverage: skipped=5 covered=4 missing=1 database=2 consul=1 browser=1 status=invalid/);
});

test('changing the expected-skipped baseline cannot hide an unexpected skip', () => {
  const ordinary = defaultFixture().ordinary.map((cases) => cases.map((item) => ({ ...item })));
  ordinary[1][0] = { className: 'Ns.B', name: 'Ns.B.Pass', outcome: 'NotExecuted' };
  const fixture = writeFixture({
    ordinary,
    expected: { total: 7, executed: 1, skipped: 6 },
  });
  const result = runFixture(fixture);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /Integration shards: shards=2 total=7 executed=1 skipped=6 status=passed/);
  assert.match(result.stdout, /Cross-task coverage: skipped=6 covered=5 missing=1 database=3 consul=1 browser=1 status=invalid/);
});

test('allowed skips fail unless the specialist report has a passed identity', () => {
  const skippedSpecialist = writeFixture({
    consul: [
      { className: 'Ns.Consul', name: 'Ns.Consul.AgentCase(reverse: True)', outcome: 'NotExecuted' },
    ],
  });
  expectInvalid(runFixture(skippedSpecialist));

  const skippedDatabase = writeFixture({
    database: [
      [{ className: 'Ns.Pg', name: 'Ns.Pg.ContractA', outcome: 'NotExecuted' }],
      defaultFixture().database[1],
    ],
  });
  expectInvalid(runFixture(skippedDatabase));

  const skippedBrowser = writeFixture({
    browser: [{ className: 'Ns.Browser', name: 'Ns.Browser.RealChromium_Case', outcome: 'NotExecuted' }],
  });
  expectInvalid(runFixture(skippedBrowser));

  const noConsul = writeFixture();
  fs.rmSync(noConsul.consulDir, { recursive: true, force: true });
  expectInvalid(runFixture(noConsul));

  const noBrowser = writeFixture();
  fs.rmSync(noBrowser.browserDir, { recursive: true, force: true });
  expectInvalid(runFixture(noBrowser));
});

test('stale, missing or mismatched artifact provenance fails', () => {
  const staleCommit = writeFixture();
  setProvenance(shardDir(staleCommit, 1), { commit: 'older-commit' });
  expectInvalid(runFixture(staleCommit));

  const staleRun = writeFixture();
  setProvenance(dbShardDir(staleRun, 2), { runId: 'older-run' });
  expectInvalid(runFixture(staleRun));

  const missing = writeFixture();
  fs.rmSync(path.join(shardDir(missing, 2), 'provenance.json'));
  expectInvalid(runFixture(missing));

  const wrongKind = writeFixture();
  setProvenance(wrongKind.consulDir, { kind: 'browser-acceptance' });
  expectInvalid(runFixture(wrongKind));

  const wrongShard = writeFixture();
  setProvenance(shardDir(wrongShard, 2), { shard: 9 });
  expectInvalid(runFixture(wrongShard));

  const expectedCommit = writeFixture();
  expectInvalid(runFixture(expectedCommit, { expectedCommit: 'ffffffffffffffffffffffffffffffffffffffff' }));

  const expectedRun = writeFixture();
  expectInvalid(runFixture(expectedRun, { expectedRunId: '111111' }));

  const browserStale = writeFixture();
  setProvenance(browserStale.browserDir, { commit: 'older-commit' });
  expectInvalid(runFixture(browserStale));
});

test('new skipped tests are blocked until a specialist job records their passing identity', () => {
  const ordinary = defaultFixture().ordinary.map((cases) => cases.map((item) => ({ ...item })));
  ordinary[1].push({ className: 'Ns.New', name: 'Ns.New.GatedCase', outcome: 'NotExecuted' });
  const blocked = writeFixture({
    ordinary,
    expected: { total: 8, executed: 2, skipped: 6 },
  });
  setInventory(shardDir(blocked, 2), ordinary[1].map((item) => item.name));
  const blockedResult = runFixture(blocked);
  assert.equal(blockedResult.status, 1);
  assert.match(blockedResult.stdout, /Cross-task coverage: skipped=6 covered=5 missing=1 database=3 consul=1 browser=1 status=invalid/);

  const database = defaultFixture().database.map((cases) => cases.map((item) => ({ ...item })));
  database[1].push({ className: 'Ns.New', name: 'Ns.New.GatedCase', outcome: 'Passed' });
  const covered = writeFixture({
    ordinary,
    database,
    expected: { total: 8, executed: 2, skipped: 6 },
  });
  setInventory(shardDir(covered, 2), ordinary[1].map((item) => item.name));
  setInventory(dbShardDir(covered, 2), database[1].map((item) => item.name));
  const coveredResult = runFixture(covered);
  assert.equal(coveredResult.status, 0, coveredResult.stderr + coveredResult.stdout);
  assert.match(coveredResult.stdout, /Cross-task coverage: skipped=6 covered=6 missing=0 database=4 consul=1 browser=1 status=passed/);
});

test('parameterized theory cases are distinct identities, not duplicates', () => {
  const fixture = writeFixture();
  const result = runFixture(fixture);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /Cross-task coverage: skipped=5 covered=5 missing=0 database=3 consul=1 browser=1 status=passed/);
});

test('legacy verifier invocation without specialist reports or provenance fails', () => {
  const fixture = writeFixture();
  const result = spawnSync(process.execPath, [
    VERIFY, fixture.root,
    '--shards', '2',
    '--expected-total', '7',
    '--expected-executed', '2',
    '--expected-skipped', '5',
  ], { encoding: 'utf8' });
  expectInvalid(result);
});

test('provenance writer CLI records commit and run identity and rejects invalid usage', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'signacore-provenance-'));
  const env = { ...process.env, GITHUB_SHA: COMMIT, GITHUB_RUN_ID: RUN_ID };
  const written = spawnSync(process.execPath, [
    PROVENANCE, 'write', directory, 'integration', '--shard', '1', '--shards', '2',
  ], { encoding: 'utf8', env });
  assert.equal(written.status, 0, written.stderr);
  assert.match(written.stdout, /Verification provenance: kind=integration status=written/);
  const data = JSON.parse(fs.readFileSync(path.join(directory, 'provenance.json'), 'utf8'));
  assert.deepEqual(data, {
    schema: 1, kind: 'integration', commit: COMMIT, runId: RUN_ID, shard: 1, shards: 2,
  });
  const invalid = spawnSync(process.execPath, [PROVENANCE, 'write', directory, 'unknown-kind'], { encoding: 'utf8' });
  assert.notEqual(invalid.status, 0);
  assert.match(invalid.stderr, /Verification provenance: status=invalid/);
  const incomplete = spawnSync(process.execPath, [
    PROVENANCE, 'write', directory, 'integration', '--shard', '1',
  ], { encoding: 'utf8' });
  assert.notEqual(incomplete.status, 0);
});
