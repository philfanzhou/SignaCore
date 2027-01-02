#!/usr/bin/env node
// Verify that the parallel integration shards and specialist jobs establish complete coverage:
// every ordinary shard produced a passing TRX and Cobertura file with matching provenance, no
// test identity is duplicated across shards, summed counters equal the checked-in baseline,
// every specialist report is a complete passing report with matching provenance, and every test
// skipped in the ordinary shards has a passed record with the same class+test identity in a
// specialist report. Reports are validated from TRX content, so changing only a numeric baseline
// cannot hide an uncovered skip.
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { verifyProvenance } from './verification_provenance.mjs';

const NS = 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010';
const TRX_NAME = 'signacore-integration.trx';
const COVERAGE_NAME = 'signacore-integration.cobertura.xml';
const DATABASE_TRX_NAME = 'signacore-database-contracts.trx';
const INVENTORY_NAME = 'inventory.json';
const IDENTITY_SEPARATOR = '\u0000';
const USAGE = 'usage: verify_integration_shards.mjs <reports-dir> --shards <count> '
  + '--expected-total <n> --expected-executed <n> --expected-skipped <n> '
  + '--database-reports <dir> --database-shards <count> '
  + '--consul-report <file> --browser-report <file> '
  + '--expected-commit <sha> --expected-run-id <id>';

export class InvalidReport extends Error {}

function decodeXml(value) {
  return value
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(Number.parseInt(hex, 16)))
    .replace(/&#([0-9]+);/g, (_, decimal) => String.fromCodePoint(Number.parseInt(decimal, 10)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

export function parseAttributes(text) {
  const attributes = {};
  const pattern = /([A-Za-z_][\w.:-]*)\s*=\s*"([^"]*)"/g;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    if (Object.hasOwn(attributes, match[1])) {
      throw new InvalidReport();
    }
    attributes[match[1]] = decodeXml(match[2]);
  }
  return attributes;
}

function readText(file, { stripBom = true } = {}) {
  try {
    const text = fs.readFileSync(file, 'utf8');
    return stripBom ? text.replace(/^\uFEFF/, '') : text;
  } catch {
    throw new InvalidReport();
  }
}

function parseInteger(value) {
  if (value === undefined || !/^-?[0-9]+$/.test(value)) {
    throw new InvalidReport();
  }
  return Number.parseInt(value, 10);
}

function assertWellFormedXml(xml) {
  let cursor = 0;
  const length = xml.length;

  const skipWhitespace = () => {
    const start = cursor;
    while (cursor < length && /\s/.test(xml[cursor])) {
      cursor += 1;
    }
    return cursor > start;
  };

  const skipComment = () => {
    const end = xml.indexOf('-->', cursor + 4);
    if (end < 0) {
      throw new InvalidReport();
    }
    cursor = end + 3;
  };

  const skipProcessingInstruction = () => {
    const end = xml.indexOf('?>', cursor + 2);
    if (end < 0) {
      throw new InvalidReport();
    }
    cursor = end + 2;
  };

  const skipMisc = () => {
    for (;;) {
      skipWhitespace();
      if (xml.startsWith('<!--', cursor)) {
        skipComment();
      } else if (xml.startsWith('<?', cursor)) {
        skipProcessingInstruction();
      } else {
        return;
      }
    }
  };

  const readName = () => {
    const match = /^[A-Za-z_:][\w:.-]*/.exec(xml.slice(cursor));
    if (!match) {
      throw new InvalidReport();
    }
    cursor += match[0].length;
    return match[0];
  };

  const parseElement = () => {
    if (xml[cursor] !== '<') {
      throw new InvalidReport();
    }
    cursor += 1;
    const name = readName();
    for (;;) {
      const hadWhitespace = skipWhitespace();
      if (xml.startsWith('/>', cursor)) {
        cursor += 2;
        return;
      }
      if (xml[cursor] === '>') {
        cursor += 1;
        break;
      }
      if (!hadWhitespace) {
        throw new InvalidReport();
      }
      const attribute = /^[A-Za-z_:][\w:.-]*/.exec(xml.slice(cursor));
      if (!attribute) {
        throw new InvalidReport();
      }
      cursor += attribute[0].length;
      skipWhitespace();
      if (xml[cursor] !== '=') {
        throw new InvalidReport();
      }
      cursor += 1;
      skipWhitespace();
      const quote = xml[cursor];
      if (quote !== '"' && quote !== "'") {
        throw new InvalidReport();
      }
      cursor += 1;
      const end = xml.indexOf(quote, cursor);
      if (end < 0 || xml.slice(cursor, end).includes('<')) {
        throw new InvalidReport();
      }
      cursor = end + 1;
    }
    for (;;) {
      if (cursor >= length) {
        throw new InvalidReport();
      }
      if (xml.startsWith('</', cursor)) {
        cursor += 2;
        const closingName = readName();
        skipWhitespace();
        if (closingName !== name || xml[cursor] !== '>') {
          throw new InvalidReport();
        }
        cursor += 1;
        return;
      }
      if (xml.startsWith('<!--', cursor)) {
        skipComment();
      } else if (xml.startsWith('<?', cursor)) {
        skipProcessingInstruction();
      } else if (xml.startsWith('<![CDATA[', cursor)) {
        const end = xml.indexOf(']]>', cursor + 9);
        if (end < 0) {
          throw new InvalidReport();
        }
        cursor = end + 3;
      } else if (xml[cursor] === '<') {
        parseElement();
      } else {
        const next = xml.indexOf('<', cursor);
        if (next < 0) {
          throw new InvalidReport();
        }
        cursor = next;
      }
    }
  };

  skipMisc();
  if (cursor >= length || xml[cursor] !== '<') {
    throw new InvalidReport();
  }
  parseElement();
  skipMisc();
  if (cursor !== length) {
    throw new InvalidReport();
  }
}

function identityKey(row) {
  return row.className + IDENTITY_SEPARATOR + row.name;
}

export function canonicalTrxTestName(displayName) {
  if (typeof displayName !== 'string' || displayName.length === 0) {
    throw new InvalidReport();
  }
  return displayName.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

export function assertInventoryMatches(report, expectedTests) {
  if (!report || !Array.isArray(report.rows) || !Array.isArray(report.names)
      || !Array.isArray(expectedTests) || expectedTests.length !== report.total) {
    throw new InvalidReport();
  }
  const expected = new Set();
  for (const name of expectedTests) {
    expected.add(canonicalTrxTestName(name));
  }
  const actual = new Set(report.names);
  if (expected.size !== report.total || actual.size !== report.total) {
    throw new InvalidReport();
  }
  for (const name of actual) {
    if (!expected.has(name)) {
      throw new InvalidReport();
    }
  }
  return true;
}

function readInventory(directory) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(directory, INVENTORY_NAME), 'utf8'));
  } catch {
    throw new InvalidReport();
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)
      || !Array.isArray(parsed.tests)
      || parsed.tests.some((name) => typeof name !== 'string' || name.length === 0)) {
    throw new InvalidReport();
  }
  return parsed.tests;
}

export function readTrx(file) {
  const xml = readText(file);
  assertWellFormedXml(xml);
  const rootMatches = [...xml.matchAll(/<TestRun\b([^>]*)>/g)];
  if (rootMatches.length !== 1) {
    throw new InvalidReport();
  }
  const rootAttributes = parseAttributes(rootMatches[0][1]);
  if (rootAttributes.xmlns !== NS) {
    throw new InvalidReport();
  }

  const definitionMatches = [...xml.matchAll(/<UnitTest\b([^>]*)>([\s\S]*?)<\/UnitTest>/g)];
  if (definitionMatches.length === 0) {
    throw new InvalidReport();
  }
  const definitions = new Map();
  for (const match of definitionMatches) {
    const attributes = parseAttributes(match[1]);
    const id = attributes.id;
    const name = attributes.name;
    if (!id || !name || definitions.has(id)) {
      throw new InvalidReport();
    }
    const methodMatch = /<TestMethod\b([^>]*?)\/?>/.exec(match[2]);
    if (!methodMatch) {
      throw new InvalidReport();
    }
    const methodAttributes = parseAttributes(methodMatch[1]);
    if (!methodAttributes.className) {
      throw new InvalidReport();
    }
    definitions.set(id, { name, className: methodAttributes.className });
  }

  const resultMatches = [...xml.matchAll(/<UnitTestResult\b([^>]*?)\/?>/g)];
  if (resultMatches.length === 0) {
    throw new InvalidReport();
  }
  const seenIds = new Set();
  const seenIdentities = new Set();
  const names = [];
  const rows = [];
  let passed = 0;
  let skipped = 0;
  for (const match of resultMatches) {
    const attributes = parseAttributes(match[1]);
    const testId = attributes.testId;
    const testName = attributes.testName;
    const outcome = attributes.outcome;
    if (!testId || !testName || !definitions.has(testId) || seenIds.has(testId)) {
      throw new InvalidReport();
    }
    seenIds.add(testId);
    const definition = definitions.get(testId);
    if (definition.name !== testName) {
      throw new InvalidReport();
    }
    const identity = definition.className + IDENTITY_SEPARATOR + testName;
    if (seenIdentities.has(identity)) {
      throw new InvalidReport();
    }
    seenIdentities.add(identity);
    if (outcome === 'Passed') {
      passed += 1;
    } else if (outcome === 'NotExecuted' || outcome === 'Skipped') {
      skipped += 1;
    } else {
      throw new InvalidReport();
    }
    names.push(testName);
    rows.push({ className: definition.className, name: testName, outcome });
  }
  if (seenIds.size !== definitions.size) {
    throw new InvalidReport();
  }

  const summaryMatches = [...xml.matchAll(/<ResultSummary\b([^>]*)>/g)];
  if (summaryMatches.length !== 1) {
    throw new InvalidReport();
  }
  const summaryAttributes = parseAttributes(summaryMatches[0][1]);
  if (summaryAttributes.outcome !== 'Completed' && summaryAttributes.outcome !== 'Passed') {
    throw new InvalidReport();
  }
  const countersMatches = [...xml.matchAll(/<Counters\b([^>]*?)\/?>/g)];
  if (countersMatches.length !== 1) {
    throw new InvalidReport();
  }
  const countersAttributes = parseAttributes(countersMatches[0][1]);
  const counters = {};
  for (const [key, value] of Object.entries(countersAttributes)) {
    counters[key] = parseInteger(value);
  }
  const required = ['total', 'executed', 'passed', 'failed', 'notExecuted'];
  if (required.some((key) => !Object.hasOwn(counters, key))) {
    throw new InvalidReport();
  }
  for (const [key, value] of Object.entries(counters)) {
    if (!['total', 'executed', 'passed', 'notExecuted'].includes(key) && value !== 0) {
      throw new InvalidReport();
    }
  }
  if (counters.total !== resultMatches.length
      || counters.executed !== passed
      || counters.passed !== passed
      || counters.failed !== 0
      || counters.notExecuted !== skipped
      || counters.executed + counters.notExecuted !== counters.total) {
    throw new InvalidReport();
  }

  return {
    total: counters.total,
    executed: counters.executed,
    skipped: counters.notExecuted,
    names,
    rows,
  };
}

function verifyCoverage(file) {
  const xml = readText(file);
  assertWellFormedXml(xml);
  const match = /<coverage\b([^>]*)>/.exec(xml);
  if (!match) {
    throw new InvalidReport();
  }
  const attributes = parseAttributes(match[1]);
  const lineRate = Number(attributes['line-rate']);
  const branchRate = Number(attributes['branch-rate']);
  const linesValid = parseInteger(attributes['lines-valid']);
  if (!Number.isFinite(lineRate) || !Number.isFinite(branchRate)
      || lineRate < 0 || lineRate > 1 || branchRate < 0 || branchRate > 1
      || linesValid <= 0) {
    throw new InvalidReport();
  }
}

function assertProvenance(directory, expected) {
  if (!verifyProvenance(directory, expected)) {
    throw new InvalidReport();
  }
}

function assertExpectedRun(expected) {
  if (!expected || typeof expected.commit !== 'string' || expected.commit.length === 0
      || typeof expected.runId !== 'string' || expected.runId.length === 0) {
    throw new InvalidReport();
  }
}

function walkFiles(root, predicate) {
  const found = [];
  let stat;
  try {
    stat = fs.statSync(root);
  } catch {
    throw new InvalidReport();
  }
  if (!stat.isDirectory()) {
    throw new InvalidReport();
  }
  const walk = (directory) => {
    let entries;
    try {
      entries = fs.readdirSync(directory, { withFileTypes: true });
    } catch {
      throw new InvalidReport();
    }
    for (const entry of entries) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && predicate(entry.name)) {
        found.push(path.resolve(full));
      }
    }
  };
  walk(root);
  return found;
}

export function verifyReports(reportsDirectory, shardCount, expected) {
  if (!Number.isInteger(shardCount) || shardCount < 1) {
    throw new InvalidReport();
  }
  assertExpectedRun(expected);
  const root = path.resolve(reportsDirectory);
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    throw new InvalidReport();
  }
  const shardPattern = /^integration-shard-([1-9][0-9]*)$/;
  const shardDirectories = entries
    .filter((entry) => entry.isDirectory() && shardPattern.test(entry.name))
    .map((entry) => Number.parseInt(shardPattern.exec(entry.name)[1], 10))
    .sort((left, right) => left - right);
  if (shardDirectories.length !== shardCount
      || shardDirectories.some((index, position) => index !== position + 1)) {
    throw new InvalidReport();
  }

  const seenIdentities = new Set();
  const shards = [];
  const rows = [];
  const skippedRows = [];
  for (let index = 1; index <= shardCount; index += 1) {
    const directory = path.join(root, 'integration-shard-' + index);
    assertProvenance(directory, {
      kind: 'integration',
      shard: index,
      shards: shardCount,
      commit: expected.commit,
      runId: expected.runId,
    });
    const report = readTrx(path.join(directory, TRX_NAME));
    verifyCoverage(path.join(directory, COVERAGE_NAME));
    assertInventoryMatches(report, readInventory(directory));
    for (const row of report.rows) {
      const key = identityKey(row);
      if (seenIdentities.has(key)) {
        throw new InvalidReport();
      }
      seenIdentities.add(key);
      rows.push(row);
      if (row.outcome !== 'Passed') {
        skippedRows.push(row);
      }
    }
    shards.push({
      index,
      total: report.total,
      executed: report.executed,
      skipped: report.skipped,
    });
  }
  const totals = shards.reduce((sum, shard) => ({
    total: sum.total + shard.total,
    executed: sum.executed + shard.executed,
    skipped: sum.skipped + shard.skipped,
  }), { total: 0, executed: 0, skipped: 0 });
  if (seenIdentities.size !== totals.total) {
    throw new InvalidReport();
  }
  return { shards, totals, rows, skippedRows };
}

export function readDatabaseContractReports(databaseDirectory, shardCount, expected) {
  if (!Number.isInteger(shardCount) || shardCount < 1) {
    throw new InvalidReport();
  }
  assertExpectedRun(expected);
  const root = path.resolve(databaseDirectory);
  const reports = walkFiles(root, (name) => name === DATABASE_TRX_NAME);
  const expectedPaths = Array.from({ length: shardCount }, (_, position) =>
    path.resolve(root, 'database-contract-shard-' + (position + 1), DATABASE_TRX_NAME));
  const actualSet = new Set(reports);
  if (reports.length !== shardCount || actualSet.size !== shardCount
      || expectedPaths.some((file) => !actualSet.has(file))) {
    throw new InvalidReport();
  }
  const seenIdentities = new Set();
  const shards = [];
  const rows = [];
  const totals = { total: 0, executed: 0, skipped: 0 };
  for (let index = 1; index <= shardCount; index += 1) {
    const directory = path.join(root, 'database-contract-shard-' + index);
    assertProvenance(directory, {
      kind: 'database-contract',
      shard: index,
      shards: shardCount,
      commit: expected.commit,
      runId: expected.runId,
    });
    const report = readTrx(path.join(directory, DATABASE_TRX_NAME));
    assertInventoryMatches(report, readInventory(directory));
    if (report.skipped !== 0) {
      throw new InvalidReport();
    }
    for (const row of report.rows) {
      if (row.outcome !== 'Passed') {
        throw new InvalidReport();
      }
      const key = identityKey(row);
      if (seenIdentities.has(key)) {
        throw new InvalidReport();
      }
      seenIdentities.add(key);
      rows.push(row);
    }
    shards.push({
      index,
      total: report.total,
      executed: report.executed,
      skipped: report.skipped,
    });
    totals.total += report.total;
    totals.executed += report.executed;
    totals.skipped += report.skipped;
  }
  return { shards, rows, totals };
}

export function readSingleReportArtifact(file, kind, expected) {
  assertExpectedRun(expected);
  const resolvedFile = path.resolve(file);
  const directory = path.dirname(resolvedFile);
  const trxFiles = walkFiles(directory, (name) => name.toLowerCase().endsWith('.trx'));
  if (trxFiles.length !== 1 || trxFiles[0] !== resolvedFile) {
    throw new InvalidReport();
  }
  assertProvenance(directory, { kind, commit: expected.commit, runId: expected.runId });
  const report = readTrx(resolvedFile);
  if (report.skipped !== 0 || report.rows.some((row) => row.outcome !== 'Passed')) {
    throw new InvalidReport();
  }
  return {
    rows: report.rows,
    totals: { total: report.total, executed: report.executed, skipped: report.skipped },
  };
}

function parseArguments(argv) {
  const options = {
    reports: null,
    shards: null,
    expectedTotal: null,
    expectedExecuted: null,
    expectedSkipped: null,
    databaseReports: null,
    databaseShards: null,
    consulReport: null,
    browserReport: null,
    expectedCommit: null,
    expectedRunId: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const value = argv[index + 1];
    if (argument === '--shards' && value !== undefined) {
      options.shards = Number(value);
      index += 1;
    } else if (argument === '--expected-total' && value !== undefined) {
      options.expectedTotal = Number(value);
      index += 1;
    } else if (argument === '--expected-executed' && value !== undefined) {
      options.expectedExecuted = Number(value);
      index += 1;
    } else if (argument === '--expected-skipped' && value !== undefined) {
      options.expectedSkipped = Number(value);
      index += 1;
    } else if (argument === '--database-reports' && value !== undefined) {
      options.databaseReports = value;
      index += 1;
    } else if (argument === '--database-shards' && value !== undefined) {
      options.databaseShards = Number(value);
      index += 1;
    } else if (argument === '--consul-report' && value !== undefined) {
      options.consulReport = value;
      index += 1;
    } else if (argument === '--browser-report' && value !== undefined) {
      options.browserReport = value;
      index += 1;
    } else if (argument === '--expected-commit' && value !== undefined) {
      options.expectedCommit = value;
      index += 1;
    } else if (argument === '--expected-run-id' && value !== undefined) {
      options.expectedRunId = value;
      index += 1;
    } else if (!argument.startsWith('--') && options.reports === null) {
      options.reports = argument;
    } else {
      throw new InvalidReport();
    }
  }
  const counts = ['shards', 'expectedTotal', 'expectedExecuted', 'expectedSkipped', 'databaseShards'];
  if (options.reports === null || options.databaseReports === null
      || options.consulReport === null || options.browserReport === null
      || options.expectedCommit === null || options.expectedRunId === null
      || counts.some((key) => !Number.isInteger(options[key]) || options[key] < 0)
      || options.shards < 1 || options.databaseShards < 1
      || options.expectedCommit.length === 0 || options.expectedRunId.length === 0
      || options.expectedExecuted + options.expectedSkipped !== options.expectedTotal) {
    throw new InvalidReport();
  }
  return options;
}

function main(argv) {
  try {
    const options = parseArguments(argv);
    const expected = { commit: options.expectedCommit, runId: options.expectedRunId };
    const result = verifyReports(options.reports, options.shards, expected);
    for (const shard of result.shards) {
      console.log('integration-shard-' + shard.index + ': total=' + shard.total
        + ' executed=' + shard.executed + ' skipped=' + shard.skipped
        + ' coverage=ok provenance=ok status=passed');
    }
    const matches = result.totals.total === options.expectedTotal
      && result.totals.executed === options.expectedExecuted
      && result.totals.skipped === options.expectedSkipped;
    console.log('Integration shards: shards=' + options.shards + ' total=' + result.totals.total
      + ' executed=' + result.totals.executed + ' skipped=' + result.totals.skipped
      + ' status=' + (matches ? 'passed' : 'invalid'));
    if (!matches) {
      return 1;
    }

    const database = readDatabaseContractReports(
      options.databaseReports, options.databaseShards, expected);
    for (const shard of database.shards) {
      console.log('database-contract-shard-' + shard.index + ': total=' + shard.total
        + ' executed=' + shard.executed + ' skipped=' + shard.skipped
        + ' provenance=ok status=passed');
    }
    console.log('Database contract reports: shards=' + options.databaseShards
      + ' total=' + database.totals.total + ' executed=' + database.totals.executed
      + ' skipped=' + database.totals.skipped + ' provenance=ok status=passed');

    const consul = readSingleReportArtifact(options.consulReport, 'consul-acceptance', expected);
    console.log('consul-acceptance: total=' + consul.totals.total
      + ' executed=' + consul.totals.executed + ' skipped=' + consul.totals.skipped
      + ' provenance=ok status=passed');
    const browser = readSingleReportArtifact(options.browserReport, 'browser-acceptance', expected);
    console.log('browser-acceptance: total=' + browser.totals.total
      + ' executed=' + browser.totals.executed + ' skipped=' + browser.totals.skipped
      + ' provenance=ok status=passed');

    const evidence = new Map();
    const addEvidence = (rows, source) => {
      for (const row of rows) {
        const key = identityKey(row);
        if (!evidence.has(key)) {
          evidence.set(key, new Set());
        }
        evidence.get(key).add(source);
      }
    };
    addEvidence(database.rows, 'database');
    addEvidence(consul.rows, 'consul');
    addEvidence(browser.rows, 'browser');

    let covered = 0;
    let missing = 0;
    const bySource = { database: 0, consul: 0, browser: 0 };
    for (const row of result.skippedRows) {
      const sources = evidence.get(identityKey(row));
      if (!sources || sources.size === 0) {
        missing += 1;
      } else {
        covered += 1;
        for (const source of sources) {
          bySource[source] += 1;
        }
      }
    }
    const coveredAll = missing === 0;
    console.log('Cross-task coverage: skipped=' + result.skippedRows.length
      + ' covered=' + covered + ' missing=' + missing
      + ' database=' + bySource.database + ' consul=' + bySource.consul
      + ' browser=' + bySource.browser
      + ' status=' + (coveredAll ? 'passed' : 'invalid'));
    return coveredAll ? 0 : 1;
  } catch {
    // XML, paths, test names and exception text may contain sensitive values; fail closed.
    console.error('Integration shards: status=invalid');
    return 1;
  }
}

const modulePath = path.resolve(fileURLToPath(import.meta.url));
const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (entryPath === modulePath) {
  process.exitCode = main(process.argv.slice(2));
}
