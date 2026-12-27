#!/usr/bin/env node
// Discover the integration test classes once, balance them across independent processes, and run
// each shard with `dotnet test --no-build`. Process isolation preserves the process-wide SQLite
// pool-clearing contract (issue #293): classes in the sqlite-process-state collection still run
// sequentially inside one process, while different shards never share a connection pool.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const USAGE = 'usage: run_integration_shards.mjs --project <csproj> --shards <count> '
  + '[--shard <index>] --results-directory <dir> --coverage-settings <file>';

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

export function assignShards(tests, shardCount) {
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

  const ordered = [...counts.entries()].sort((left, right) =>
    right[1] - left[1] || (left[0] < right[0] ? -1 : left[0] > right[0] ? 1 : 0));
  const shards = Array.from({ length: shardCount }, () => ({ classes: [], testCount: 0 }));
  for (const [className, count] of ordered) {
    let target = 0;
    for (let index = 1; index < shardCount; index += 1) {
      if (shards[index].testCount < shards[target].testCount) {
        target = index;
      }
    }
    shards[target].classes.push(className);
    shards[target].testCount += count;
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
    shards: 4,
    shard: null,
    resultsDirectory: 'reports',
    coverageSettings: 'tests/coverage.settings.xml',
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
  console.log(`Starting integration shard ${index}: ${shard.classes.length} classes, ${shard.testCount} tests.`);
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
    const shards = selectShards(assignShards(tests, options.shards), options.shard);
    const reportsRoot = path.resolve(options.resultsDirectory);
    fs.mkdirSync(reportsRoot, { recursive: true });

    const runs = shards.map(({ index, shard }) => {
      const shardDirectory = path.join(reportsRoot, `integration-shard-${index}`);
      fs.rmSync(shardDirectory, { recursive: true, force: true });
      fs.mkdirSync(shardDirectory, { recursive: true });
      const args = shardArguments(options, shard, shardDirectory);
      return runShard(index, shard, args);
    });
    const results = await Promise.all(runs);
    const failed = results.filter((result) => result.code !== 0);
    if (failed.length > 0) {
      const indexes = failed.map((result) => result.index).join(', ');
      console.error(`Integration shards failed: ${indexes}`);
      return 1;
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
