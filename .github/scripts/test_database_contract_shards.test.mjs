// Synthetic acceptance tests for database contract sharding; no database or network required.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  SELECTION_TOKENS,
  isSelectedTest,
  methodFullyQualifiedName,
  partitionDatabaseContractShards,
  selectShards,
  shardFilter,
} from './run_database_contract_shards.mjs';

test('selection follows method names and ignores theory arguments', () => {
  assert.deepEqual([...SELECTION_TOKENS], [
    'DatabaseContractTests',
    'ServiceMantleInstallationAdoptionTests',
    'ServiceMantleMigrationGateTests',
    'ManagementKeyRingPostgreSqlContractTests',
  ]);
  assert.equal(isSelectedTest(
    'SignaCore.Tests.Integration.AlphaDatabaseContractTests.One'), true);
  assert.equal(isSelectedTest(
    'SignaCore.Tests.Integration.OidcMultiInstanceAcceptanceTests.'
    + 'PublicCodeDatabaseContractTests_PostgreSql_X(change: "application")'), true);
  assert.equal(isSelectedTest(
    'SignaCore.Tests.Integration.ServiceMantleMigrationGateTests.Gate'), true);
  assert.equal(isSelectedTest(
    'SignaCore.Tests.Integration.ArgumentOnlyTests.Other('
    + 'victim: typeof(SignaCore.Tests.Integration.SqliteDatabaseContractTests))'), false);
  assert.equal(methodFullyQualifiedName('Ns.Class.Method(arg: 1)'), 'Ns.Class.Method');
});

test('partition balances selected classes and keeps partial classes at method scope', () => {
  const allTests = [
    'SignaCore.Tests.Integration.AlphaDatabaseContractTests.One',
    'SignaCore.Tests.Integration.AlphaDatabaseContractTests.Two(useBearer: False)',
    'SignaCore.Tests.Integration.AlphaDatabaseContractTests.Two(useBearer: True)',
    'SignaCore.Tests.Integration.ServiceMantleInstallationAdoptionTests.Adopt',
    'SignaCore.Tests.Integration.ServiceMantleMigrationGateTests.Gate',
    'SignaCore.Tests.Integration.ManagementKeyRingPostgreSqlContractTests.Rotate',
    'SignaCore.Tests.Integration.MixedAcceptanceTests.'
      + 'CodeDatabaseContractTests_PostgreSql_Two(flag: False)',
    'SignaCore.Tests.Integration.MixedAcceptanceTests.'
      + 'CodeDatabaseContractTests_PostgreSql_Two(flag: True)',
    'SignaCore.Tests.Integration.MixedAcceptanceTests.UnrelatedScenario',
    'SignaCore.Tests.Integration.ArgumentOnlyTests.Other('
      + 'victim: typeof(SignaCore.Tests.Integration.AlphaDatabaseContractTests))',
  ];
  const first = partitionDatabaseContractShards(allTests, 3);
  const second = partitionDatabaseContractShards(allTests, 3);
  assert.deepEqual(first, second);
  assert.equal(first.length, 3);
  assert.deepEqual(first.map((shard) => shard.index), [1, 2, 3]);
  assert.deepEqual(first.map((shard) => shard.testCount), [3, 3, 2]);

  const assigned = first.flatMap((shard) => shard.tests);
  assert.equal(assigned.length, 8);
  assert.equal(new Set(assigned).size, 8);
  assert.equal(assigned.includes(
    'SignaCore.Tests.Integration.MixedAcceptanceTests.UnrelatedScenario'), false);
  assert.equal(assigned.some((name) => name.startsWith(
    'SignaCore.Tests.Integration.ArgumentOnlyTests.')), false);
  assert.equal(first.reduce((sum, shard) => sum + shard.testCount, 0), 8);

  const units = first.flatMap((shard) => shard.units);
  const alpha = units.find((unit) => unit.className
    === 'SignaCore.Tests.Integration.AlphaDatabaseContractTests');
  assert.deepEqual(alpha.selectors, [
    'SignaCore.Tests.Integration.AlphaDatabaseContractTests.',
  ]);
  const mixed = units.find((unit) => unit.className
    === 'SignaCore.Tests.Integration.MixedAcceptanceTests');
  assert.deepEqual(mixed.selectors, [
    'SignaCore.Tests.Integration.MixedAcceptanceTests.CodeDatabaseContractTests_PostgreSql_Two',
  ]);
  assert.equal(mixed.testCount, 2);

  for (const shard of first) {
    assert.equal(shard.filter, shardFilter(shard.selectors));
    assert.equal(shard.filter.split('|').length, shard.selectors.length);
    assert.equal(shard.filter.split('|').every((clause) =>
      clause.startsWith('FullyQualifiedName~')), true);
  }
});

test('selector collisions and empty selections fail closed', () => {
  assert.throws(() => partitionDatabaseContractShards([
    'Ns.Other.OnlyOne',
  ], 1));
  assert.throws(() => partitionDatabaseContractShards([
    'Ns.SuiteContractTests.DatabaseContractTestsA',
    'Ns.SuiteContractTests.DatabaseContractTestsB',
    'Ns.SuiteContractTests.Extra.Other',
  ], 1));
  const tests = [
    'Ns.A.AlphaDatabaseContractTests.One',
    'Ns.B.BetaDatabaseContractTests.One',
  ];
  assert.throws(() => partitionDatabaseContractShards(tests, 3));
  assert.throws(() => partitionDatabaseContractShards(tests, 0));
});

test('single shard selection runs only the requested shard', () => {
  const shards = partitionDatabaseContractShards([
    'Ns.A.AlphaDatabaseContractTests.One',
    'Ns.B.BetaDatabaseContractTests.One',
  ], 2);
  assert.deepEqual(selectShards(shards, null), shards);
  const selected = selectShards(shards, 2);
  assert.equal(selected.length, 1);
  assert.equal(selected[0], shards[1]);
  assert.throws(() => selectShards(shards, 0));
  assert.throws(() => selectShards(shards, 3));
  assert.throws(() => selectShards(shards, 1.5));
});
