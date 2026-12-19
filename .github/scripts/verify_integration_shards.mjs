#!/usr/bin/env node
// Verify that the parallel integration shards match the full baseline inventory: every shard
// produced a passing TRX and Cobertura file, no test name is duplicated across shards, and the
// summed total/executed/skipped counters equal the checked-in baseline.
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const NS = 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010';
const TRX_NAME = 'signacore-integration.trx';
const COVERAGE_NAME = 'signacore-integration.cobertura.xml';
const USAGE = 'usage: verify_integration_shards.mjs <reports-dir> --shards <count> '
  + '--expected-total <n> --expected-executed <n> --expected-skipped <n>';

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
  const names = [];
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
    if (outcome === 'Passed') {
      passed += 1;
    } else if (outcome === 'NotExecuted' || outcome === 'Skipped') {
      skipped += 1;
    } else {
      throw new InvalidReport();
    }
    names.push(testName);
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

export function verifyReports(reportsDirectory, shardCount) {
  if (!Number.isInteger(shardCount) || shardCount < 1) {
    throw new InvalidReport();
  }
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

  const seenNames = new Set();
  const shards = [];
  for (let index = 1; index <= shardCount; index += 1) {
    const directory = path.join(root, `integration-shard-${index}`);
    const report = readTrx(path.join(directory, TRX_NAME));
    verifyCoverage(path.join(directory, COVERAGE_NAME));
    for (const name of report.names) {
      if (seenNames.has(name)) {
        throw new InvalidReport();
      }
      seenNames.add(name);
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
  if (seenNames.size !== totals.total) {
    throw new InvalidReport();
  }
  return { shards, totals };
}

function parseArguments(argv) {
  const options = {
    reports: null,
    shards: null,
    expectedTotal: null,
    expectedExecuted: null,
    expectedSkipped: null,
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
    } else if (!argument.startsWith('--') && options.reports === null) {
      options.reports = argument;
    } else {
      throw new InvalidReport();
    }
  }
  const counts = ['shards', 'expectedTotal', 'expectedExecuted', 'expectedSkipped'];
  if (options.reports === null || counts.some((key) =>
    !Number.isInteger(options[key]) || options[key] < 0)
      || options.shards < 1
      || options.expectedExecuted + options.expectedSkipped !== options.expectedTotal) {
    throw new InvalidReport();
  }
  return options;
}

function main(argv) {
  try {
    const options = parseArguments(argv);
    const result = verifyReports(options.reports, options.shards);
    for (const shard of result.shards) {
      console.log(`integration-shard-${shard.index}: total=${shard.total} `
        + `executed=${shard.executed} skipped=${shard.skipped} coverage=ok status=passed`);
    }
    const matches = result.totals.total === options.expectedTotal
      && result.totals.executed === options.expectedExecuted
      && result.totals.skipped === options.expectedSkipped;
    console.log(`Integration shards: shards=${options.shards} total=${result.totals.total} `
      + `executed=${result.totals.executed} skipped=${result.totals.skipped} `
      + `status=${matches ? 'passed' : 'invalid'}`);
    return matches ? 0 : 1;
  } catch (error) {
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
