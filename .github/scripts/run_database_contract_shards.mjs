#!/usr/bin/env node
// Discover the integration tests once, select the database contract inventory, balance the
// selected units across independent processes, and run one or all shards with `dotnet test
// --no-build`. Selection keeps the historical VSTest filter semantics: a test belongs to the
// database contract matrix when its fully qualified method name contains one of SELECTION_TOKENS.
// A fully selected class uses one class selector; a partially selected class uses one method
// selector per selected method so unrelated methods in the same class stay out of this matrix.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { classOfTestName, parseDiscoveredTests } from './run_integration_shards.mjs';

const USAGE = 'usage: run_database_contract_shards.mjs --project <csproj> --shards <count> '
  + '[--shard <index>] --results-directory <dir>';

// This job owns every test gated on RUN_SIGNACORE_DATABASE_CONTRACTS: a gated class that no
// selector matches silently loses its PostgreSQL coverage to the local-only skip. Most gated
// classes match the DatabaseContractTests suffix; the key ring, adoption and migration-gate
// suites keep their own names, so they are listed explicitly alongside that suffix.
export const SELECTION_TOKENS = Object.freeze([
  'DatabaseContractTests',
  'ServiceMantleInstallationAdoptionTests',
  'ServiceMantleMigrationGateTests',
  'ManagementKeyRingPostgreSqlContractTests',
]);

export function methodFullyQualifiedName(testName) {
  return testName.split('(', 1)[0];
}

export function isSelectedTest(testName) {
  const method = methodFullyQualifiedName(testName);
  return SELECTION_TOKENS.some((token) => method.includes(token));
}

export function shardFilter(selectors) {
  return selectors.map((selector) => `FullyQualifiedName~${selector}`).join('|');
}

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function selectorMatchesTest(testName, selector) {
  return methodFullyQualifiedName(testName).includes(selector);
}

export function partitionDatabaseContractShards(allTests, shardCount) {
  if (!Number.isInteger(shardCount) || shardCount < 1) {
    throw new Error('Shard count must be a positive integer.');
  }
  const selected = allTests.filter(isSelectedTest);
  if (selected.length === 0) {
    throw new Error('No database contract tests were discovered.');
  }

  const totals = new Map();
  for (const testName of allTests) {
    const className = classOfTestName(testName);
    totals.set(className, (totals.get(className) ?? 0) + 1);
  }
  const selectedByClass = new Map();
  for (const testName of selected) {
    const className = classOfTestName(testName);
    if (!selectedByClass.has(className)) {
      selectedByClass.set(className, []);
    }
    selectedByClass.get(className).push(testName);
  }
  if (selectedByClass.size < shardCount) {
    throw new Error('Shard count exceeds the number of selected test classes.');
  }

  const units = [...selectedByClass.entries()].map(([className, tests]) => {
    const wholeClass = tests.length === totals.get(className);
    const selectors = wholeClass
      ? [`${className}.`]
      : [...new Set(tests.map(methodFullyQualifiedName))].sort(compareText);
    return { className, testCount: tests.length, tests, selectors };
  });
  units.sort((left, right) =>
    right.testCount - left.testCount || compareText(left.className, right.className));

  const buckets = Array.from({ length: shardCount }, () => ({ units: [], testCount: 0 }));
  for (const unit of units) {
    let target = 0;
    for (let index = 1; index < shardCount; index += 1) {
      if (buckets[index].testCount < buckets[target].testCount) {
        target = index;
      }
    }
    buckets[target].units.push(unit);
    buckets[target].testCount += unit.testCount;
  }

  return buckets.map((bucket, position) => {
    bucket.units.sort((left, right) => compareText(left.className, right.className));
    const selectors = bucket.units.flatMap((unit) => unit.selectors).sort(compareText);
    const tests = bucket.units.flatMap((unit) => unit.tests);
    const expected = new Set(tests);
    for (const testName of allTests) {
      const matched = selectors.some((selector) => selectorMatchesTest(testName, selector));
      if (matched !== expected.has(testName)) {
        throw new Error('Shard selector matched a different test inventory.');
      }
    }
    return {
      index: position + 1,
      units: bucket.units,
      selectors,
      tests,
      testCount: tests.length,
      filter: shardFilter(selectors),
    };
  });
}

export function selectShards(shards, shardIndex) {
  if (shardIndex === null || shardIndex === undefined) {
    return shards;
  }
  if (!Number.isInteger(shardIndex) || shardIndex < 1 || shardIndex > shards.length) {
    throw new Error('Shard index is out of range.');
  }
  return [shards[shardIndex - 1]];
}

function parseArguments(argv) {
  const options = {
    project: null,
    shards: 4,
    shard: null,
    resultsDirectory: 'reports',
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

function discoverTests(project, filter) {
  const args = [
    'test', project,
    '--configuration', 'Release',
    '--no-build', '--no-restore',
    '--list-tests', 'text',
    '--no-ansi',
  ];
  if (filter !== undefined) {
    args.push('--filter', filter);
  }
  const result = spawnSync('dotnet', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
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
    '--report-xunit-trx',
    '--report-xunit-trx-filename', 'signacore-database-contracts.trx',
    '--output', 'Detailed',
    '--results-directory', shardDirectory,
    '--hangdump',
    '--hangdump-timeout', '5m',
    '--filter', shard.filter,
  ];
}

function runShard(shard, args) {
  console.log(`Starting database contract shard ${shard.index}: ${shard.units.length} classes, ${shard.testCount} tests.`);
  return new Promise((resolve) => {
    const child = spawn('dotnet', args, { stdio: 'inherit' });
    child.on('error', () => resolve({ index: shard.index, code: 1 }));
    child.on('exit', (code, signal) => resolve({
      index: shard.index,
      code: code ?? (signal ? 1 : 0),
    }));
  });
}

async function main(argv) {
  try {
    const options = parseArguments(argv);
    const allTests = discoverTests(options.project);
    const shards = selectShards(
      partitionDatabaseContractShards(allTests, options.shards), options.shard);
    const reportsRoot = path.resolve(options.resultsDirectory);
    fs.mkdirSync(reportsRoot, { recursive: true });

    const runs = shards.map((shard) => {
      const expected = new Set(shard.tests);
      const filtered = discoverTests(options.project, shard.filter);
      if (filtered.length !== expected.size || filtered.some((name) => !expected.has(name))) {
        throw new Error(`Shard ${shard.index} filter did not match the planned test inventory.`);
      }
      const shardDirectory = path.join(reportsRoot, `database-contract-shard-${shard.index}`);
      fs.rmSync(shardDirectory, { recursive: true, force: true });
      fs.mkdirSync(shardDirectory, { recursive: true });
      const args = shardArguments(options, shard, shardDirectory);
      return { shard, args };
    });
    const results = await Promise.all(runs.map((run) => runShard(run.shard, run.args)));
    const failed = results.filter((result) => result.code !== 0);
    if (failed.length > 0) {
      const indexes = failed.map((result) => result.index).join(', ');
      console.error(`Database contract shards failed: ${indexes}`);
      return 1;
    }
    const executedTests = shards.reduce((sum, shard) => sum + shard.testCount, 0);
    console.log(`Database contract shards completed: ${shards.length} processes, ${executedTests} tests.`);
    return 0;
  } catch (error) {
    console.error(`run_database_contract_shards: ${error.message}`);
    return 1;
  }
}

const modulePath = path.resolve(fileURLToPath(import.meta.url));
const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (entryPath === modulePath) {
  process.exitCode = await main(process.argv.slice(2));
}
