#!/usr/bin/env node
// Discover the integration test classes once, balance them across independent processes, and run
// each shard with `dotnet test --no-build`. Process isolation preserves the process-wide SQLite
// pool-clearing contract (issue #293): classes in the sqlite-process-state collection still run
// sequentially inside one process, while different shards never share a connection pool. Classes
// are balanced by recorded duration weights (integration-test-weights.json) because the suite
// runs mostly inside one xunit collection; a class-count split lets one long class set the wall
// time of its shard. Classes missing from the weights file fall back to a per-test estimate.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { assertInventoryMatches, readTrx } from './verify_integration_shards.mjs';
import { writeProvenance } from './verification_provenance.mjs';

const USAGE = 'usage: run_integration_shards.mjs --project <csproj> --shards <count> '
  + '[--shard <index>] --results-directory <dir> --coverage-settings <file> [--weights <file>]';

const DEFAULT_WEIGHTS = fileURLToPath(new URL('./integration-test-weights.json', import.meta.url));
const FALLBACK_WEIGHT_PER_TEST = 500;

export function parseDiscoveredTests(output) {
  const tests = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('SignaCore.')) {
      tests.push(line);
    }
  }
  if (tests.length === 0) {
    throw new Error('Test discovery returned no tests.');
  }
  if (new Set(tests).size !== tests.length) {
    throw new Error('Test discovery returned duplicate test names.');
  }
  return tests;
}

export function classOfTestName(testName) {
  const beforeArguments = testName.split('(', 1)[0];
  const separator = beforeArguments.lastIndexOf('.');
  if (separator <= 0 || separator === beforeArguments.length - 1) {
    throw new Error('A discovered test name has no fully qualified class prefix.');
  }
  return beforeArguments.slice(0, separator);
}

export function validateWeights(weights, source = 'weights') {
  if (!weights || typeof weights !== 'object' || Array.isArray(weights)
      || !weights.classes || typeof weights.classes !== 'object' || Array.isArray(weights.classes)) {
    throw new Error(`Invalid weights file: ${source}.`);
  }
  for (const [className, value] of Object.entries(weights.classes)) {
    if (typeof className !== 'string' || className.length === 0
        || typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
      throw new Error(`Invalid class weight in ${source}.`);
    }
  }
  return weights.classes;
}

export function loadWeights(file) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    throw new Error(`Could not read or parse weights file: ${file}.`);
  }
  validateWeights(parsed, file);
  return parsed;
}

export function assignShards(tests, shardCount, weights = null) {
  if (!Number.isInteger(shardCount) || shardCount < 1) {
    throw new Error('Shard count must be a positive integer.');
  }
  const counts = new Map();
  for (const test of tests) {
    const className = classOfTestName(test);
    counts.set(className, (counts.get(className) ?? 0) + 1);
  }
  if (counts.size < shardCount) {
    throw new Error('Shard count exceeds the number of discovered test classes.');
  }

  const table = weights === null || weights === undefined
    ? null
    : validateWeights(weights, 'shard weights');
  const ordered = [...counts.entries()].map(([className, testCount]) => ({
    className,
    testCount,
    weight: table === null
      ? testCount
      : (Object.hasOwn(table, className)
        ? table[className]
        : testCount * FALLBACK_WEIGHT_PER_TEST),
  })).sort((left, right) =>
    right.weight - left.weight
    || (left.className < right.className ? -1 : left.className > right.className ? 1 : 0));
  const shards = Array.from({ length: shardCount }, () => ({
    classes: [],
    testCount: 0,
    weight: 0,
  }));
  for (const unit of ordered) {
    let target = 0;
    for (let index = 1; index < shardCount; index += 1) {
      if (shards[index].weight < shards[target].weight) {
        target = index;
      }
    }
    shards[target].classes.push(unit.className);
    shards[target].testCount += unit.testCount;
    shards[target].weight += unit.weight;
  }
  for (const shard of shards) {
    shard.classes.sort();
  }
  return shards;
}

export function selectShards(shards, shardIndex) {
  if (shardIndex === null || shardIndex === undefined) {
    return shards.map((shard, position) => ({ index: position + 1, shard }));
  }
  if (!Number.isInteger(shardIndex) || shardIndex < 1 || shardIndex > shards.length) {
    throw new Error('Shard index is out of range.');
  }
  return [{ index: shardIndex, shard: shards[shardIndex - 1] }];
}

function parseArguments(argv) {
  const options = {
    project: null,
    shards: 6,
    shard: null,
    resultsDirectory: 'reports',
    coverageSettings: 'tests/coverage.settings.xml',
    weights: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const value = argv[index + 1];
    if (argument === '--project' && value !== undefined) {
      options.project = value;
      index += 1;
    } else if (argument === '--shards' && value !== undefined) {
      options.shards = Number(value);
      index += 1;
    } else if (argument === '--shard' && value !== undefined) {
      options.shard = Number(value);
      index += 1;
    } else if (argument === '--results-directory' && value !== undefined) {
      options.resultsDirectory = value;
      index += 1;
    } else if (argument === '--coverage-settings' && value !== undefined) {
      options.coverageSettings = value;
      index += 1;
    } else if (argument === '--weights' && value !== undefined) {
      options.weights = value;
      index += 1;
    } else {
      throw new Error(USAGE);
    }
  }
  if (!options.project) {
    throw new Error(USAGE);
  }
  if (!Number.isInteger(options.shards) || options.shards < 1) {
    throw new Error(USAGE);
  }
  if (options.shard !== null
      && (!Number.isInteger(options.shard) || options.shard < 1 || options.shard > options.shards)) {
    throw new Error(USAGE);
  }
  return options;
}

function discoverTests(project) {
  const result = spawnSync('dotnet', [
    'test', project,
    '--configuration', 'Release',
    '--no-build', '--no-restore',
    '--list-tests', 'text',
    '--no-ansi',
  ], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (result.error) {
    throw new Error('Could not start dotnet test for discovery.');
  }
  if (result.status !== 0) {
    if (result.stderr) {
      process.stderr.write(result.stderr);
    }
    throw new Error(`Test discovery exited with code ${result.status}.`);
  }
  return parseDiscoveredTests(result.stdout);
}

function shardArguments(options, shard, shardDirectory) {
  return [
    'test', options.project,
    '--configuration', 'Release',
    '--no-build', '--no-restore',
    '--coverage',
    '--coverage-output', 'signacore-integration.cobertura.xml',
    '--coverage-output-format', 'cobertura',
    '--coverage-settings', options.coverageSettings,
    '--report-xunit-trx',
    '--report-xunit-trx-filename', 'signacore-integration.trx',
    '--results-directory', shardDirectory,
    ...shard.classes.flatMap((className) => ['--filter-class', className]),
  ];
}

function runShard(index, shard, args) {
  console.log(`Starting integration shard ${index}: ${shard.classes.length} classes, ${shard.testCount} tests, ${(shard.weight / 1000).toFixed(1)}s weighted estimate.`);
  return new Promise((resolve) => {
    const child = spawn('dotnet', args, { stdio: 'inherit' });
    child.on('error', () => resolve({ index, code: 1 }));
    child.on('exit', (code, signal) => resolve({
      index,
      code: code ?? (signal ? 1 : 0),
    }));
  });
}

async function main(argv) {
  try {
    const options = parseArguments(argv);
    const tests = discoverTests(options.project);
    const weights = loadWeights(options.weights ?? DEFAULT_WEIGHTS);
    const shards = selectShards(assignShards(tests, options.shards, weights), options.shard);
    const reportsRoot = path.resolve(options.resultsDirectory);
    fs.mkdirSync(reportsRoot, { recursive: true });

    const planned = shards.map(({ index, shard }) => {
      const classes = new Set(shard.classes);
      const expectedTests = tests.filter((name) => classes.has(classOfTestName(name)));
      if (expectedTests.length !== shard.testCount) {
        throw new Error('A shard planned inventory does not match discovery.');
      }
      const shardDirectory = path.join(reportsRoot, `integration-shard-${index}`);
      fs.rmSync(shardDirectory, { recursive: true, force: true });
      fs.mkdirSync(shardDirectory, { recursive: true });
      writeProvenance(shardDirectory, {
        kind: 'integration',
        shard: index,
        shards: options.shards,
      });
      fs.writeFileSync(path.join(shardDirectory, 'inventory.json'),
        JSON.stringify({ tests: expectedTests }, null, 2) + '\n', 'utf8');
      const args = shardArguments(options, shard, shardDirectory);
      return { index, shard, shardDirectory, expectedTests, args };
    });
    const runs = planned.map((entry) => runShard(entry.index, entry.shard, entry.args));
    const results = await Promise.all(runs);
    const failed = results.filter((result) => result.code !== 0);
    if (failed.length > 0) {
      const indexes = failed.map((result) => result.index).join(', ');
      console.error(`Integration shards failed: ${indexes}`);
      return 1;
    }
    for (const entry of planned) {
      try {
        const report = readTrx(path.join(entry.shardDirectory, 'signacore-integration.trx'));
        assertInventoryMatches(report, entry.expectedTests);
      } catch {
        throw new Error('A shard report does not match the discovered test inventory.');
      }
    }
    const executedTests = shards.reduce((sum, entry) => sum + entry.shard.testCount, 0);
    console.log(`Integration shards completed: ${shards.length} processes, ${executedTests} tests.`);
    return 0;
  } catch (error) {
    console.error(`run_integration_shards: ${error.message}`);
    return 1;
  }
}

const modulePath = path.resolve(fileURLToPath(import.meta.url));
const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (entryPath === modulePath) {
  process.exitCode = await main(process.argv.slice(2));
}
