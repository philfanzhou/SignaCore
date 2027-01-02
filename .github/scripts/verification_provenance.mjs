#!/usr/bin/env node
// Records and checks the provenance of a test artifact: which commit and workflow run produced it.
// The aggregate gate rejects reports without provenance matching the current run so an older
// artifact cannot be substituted for the current build.
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

export const PROVENANCE_NAME = 'provenance.json';
export const PROVENANCE_SCHEMA = 1;
const KINDS = new Set(['integration', 'database-contract', 'consul-acceptance', 'browser-acceptance']);
const USAGE = 'usage: verification_provenance.mjs write <directory> <kind> '
  + '[--shard <index> --shards <count>]';

export function writeProvenance(directory, options = {}) {
  const {
    kind,
    shard = null,
    shards = null,
    commit = process.env.GITHUB_SHA ?? null,
    runId = process.env.GITHUB_RUN_ID ?? null,
  } = options;
  if (typeof directory !== 'string' || directory.length === 0) {
    throw new Error('A provenance directory is required.');
  }
  if (!KINDS.has(kind)) {
    throw new Error('Unknown verification artifact kind.');
  }
  if ((shard === null) !== (shards === null)) {
    throw new Error('Both shard and shards are required together.');
  }
  if (shard !== null && (!Number.isInteger(shard) || shard < 1
      || !Number.isInteger(shards) || shards < 1 || shard > shards)) {
    throw new Error('Invalid shard provenance.');
  }
  if (commit !== null && (typeof commit !== 'string' || commit.length === 0)) {
    throw new Error('Invalid commit provenance.');
  }
  if (runId !== null && (typeof runId !== 'string' || runId.length === 0)) {
    throw new Error('Invalid run provenance.');
  }
  const provenance = {
    schema: PROVENANCE_SCHEMA,
    kind,
    commit,
    runId,
    shard,
    shards,
  };
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, PROVENANCE_NAME),
    JSON.stringify(provenance, null, 2) + '\n', 'utf8');
  return provenance;
}

export function readProvenance(directory) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(directory, PROVENANCE_NAME), 'utf8'));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }
  return parsed;
}

export function verifyProvenance(directory, expected) {
  if (!expected || typeof expected.kind !== 'string'
      || typeof expected.commit !== 'string' || expected.commit.length === 0
      || typeof expected.runId !== 'string' || expected.runId.length === 0) {
    return false;
  }
  const actual = readProvenance(directory);
  if (!actual || actual.schema !== PROVENANCE_SCHEMA || actual.kind !== expected.kind) {
    return false;
  }
  if (actual.commit !== expected.commit || actual.runId !== expected.runId) {
    return false;
  }
  if (Object.hasOwn(expected, 'shard') && actual.shard !== expected.shard) {
    return false;
  }
  if (Object.hasOwn(expected, 'shards') && actual.shards !== expected.shards) {
    return false;
  }
  return true;
}

function parseWriteArguments(argv) {
  if (argv[0] !== 'write' || argv.length < 3) {
    throw new Error(USAGE);
  }
  const directory = argv[1];
  const kind = argv[2];
  const options = { kind };
  for (let index = 3; index < argv.length; index += 1) {
    const argument = argv[index];
    const value = argv[index + 1];
    if (argument === '--shard' && value !== undefined) {
      options.shard = Number(value);
      index += 1;
    } else if (argument === '--shards' && value !== undefined) {
      options.shards = Number(value);
      index += 1;
    } else {
      throw new Error(USAGE);
    }
  }
  if ((options.shard === undefined) !== (options.shards === undefined)) {
    throw new Error(USAGE);
  }
  return { directory, options };
}

function main(argv) {
  try {
    const { directory, options } = parseWriteArguments(argv);
    writeProvenance(directory, options);
    console.log(`Verification provenance: kind=${options.kind} status=written`);
    return 0;
  } catch {
    console.error('Verification provenance: status=invalid');
    return 1;
  }
}

const modulePath = path.resolve(fileURLToPath(import.meta.url));
const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (entryPath === modulePath) {
  process.exitCode = main(process.argv.slice(2));
}
