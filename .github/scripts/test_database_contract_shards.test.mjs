// Synthetic acceptance tests for database contract sharding; no database or network required.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  SELECTION_TOKENS,
  isSelectedTest,
  loadWeights,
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
    'StartupPostgreSqlTargetPreparationTests',
    'MigrationRecoveryAcceptanceTests',
    'SystemSettingsRetirementTests',
  ]);
  for (const name of [
    'SignaCore.IntegrationTests.Integration.StartupPostgreSqlTargetPreparationTests.'
      + 'MissingDatabase_IsCreatedThroughSharedPreparationAndStartupReachesSetup',
    'SignaCore.Tests.Integration.Integration.MigrationRecoveryAcceptanceTests.'
      + 'VersionTooNew_FailsEveryStartWithTheFixedCode_AndNeverLoops',
    'SignaCore.Tests.Integration.SystemSettingsRetirementTests.'
      + 'PostgreSql_FreshDatabase_AppliesTheGuardedDropInsideTheInitialChain',
  ]) {
    assert.equal(isSelectedTest(name), true, name);
  }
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

test('weighted partition splits configured classes at method scope', () => {
  const allTests = [
    'SignaCore.Tests.Integration.MixedAcceptanceTests.CodeDatabaseContractTests_One(a: 1)',
    'SignaCore.Tests.Integration.MixedAcceptanceTests.CodeDatabaseContractTests_One(a: 2)',
    'SignaCore.Tests.Integration.MixedAcceptanceTests.CodeDatabaseContractTests_Two',
    'SignaCore.Tests.Integration.MixedAcceptanceTests.UnrelatedScenario',
    'SignaCore.Tests.Integration.BetaDatabaseContractTests.One',
    'SignaCore.Tests.Integration.GammaDatabaseContractTests.One',
  ];
  const weights = {
    classes: {
      'SignaCore.Tests.Integration.MixedAcceptanceTests': 6500,
      'SignaCore.Tests.Integration.BetaDatabaseContractTests': 3000,
      'SignaCore.Tests.Integration.GammaDatabaseContractTests': 2000,
    },
    splitClasses: {
      'SignaCore.Tests.Integration.MixedAcceptanceTests': {
        CodeDatabaseContractTests_One: 5000,
        CodeDatabaseContractTests_Two: 500,
      },
    },
  };
  const first = partitionDatabaseContractShards(allTests, 2, weights);
  const second = partitionDatabaseContractShards(allTests, 2, weights);
  assert.deepEqual(first, second);
  assert.equal(first.length, 2);
  assert.equal(first.reduce((sum, shard) => sum + shard.testCount, 0), 5);
  assert.equal(new Set(first.flatMap((shard) => shard.tests)).size, 5);
  const assigned = first.flatMap((shard) => shard.tests);
  assert.equal(assigned.includes(
    'SignaCore.Tests.Integration.MixedAcceptanceTests.UnrelatedScenario'), false);

  const units = first.flatMap((shard) => shard.units);
  const one = units.find((unit) => unit.methodName === 'CodeDatabaseContractTests_One');
  assert.deepEqual(one.selectors, [
    'SignaCore.Tests.Integration.MixedAcceptanceTests.CodeDatabaseContractTests_One',
  ]);
  assert.equal(one.testCount, 2);
  assert.equal(one.weight, 5000);
  const two = units.find((unit) => unit.methodName === 'CodeDatabaseContractTests_Two');
  assert.deepEqual(two.selectors, [
    'SignaCore.Tests.Integration.MixedAcceptanceTests.CodeDatabaseContractTests_Two',
  ]);
  assert.equal(two.weight, 500);
  assert.equal(units.find((unit) => unit.className.endsWith('BetaDatabaseContractTests')).weight, 3000);
  assert.deepEqual(first.map((shard) => shard.weight).sort((a, b) => a - b), [5000, 5500]);
  for (const shard of first) {
    assert.equal(shard.filter, shardFilter(shard.selectors));
  }

  const fallback = partitionDatabaseContractShards(
    ['SignaCore.Tests.Integration.BetaDatabaseContractTests.One'], 1, { classes: {}, splitClasses: {} });
  assert.equal(fallback[0].weight, 1000);
  assert.throws(() => partitionDatabaseContractShards(allTests, 2, { wrong: {} }));
  assert.throws(() => partitionDatabaseContractShards(allTests, 2, {
    classes: {},
    splitClasses: { 'SignaCore.Tests.Integration.MixedAcceptanceTests': { One: -1 } },
  }));
});

test('checked-in database contract weights cover classes and split methods', () => {
  const weights = loadWeights(new URL('./database-contract-shard-weights.json', import.meta.url));
  const classes = Object.entries(weights.classes);
  assert.equal(classes.length > 30, true);
  for (const [className, value] of classes) {
    assert.match(className, /^SignaCore\./);
    assert.equal(Number.isInteger(value), true);
    assert.equal(value >= 0, true);
  }
  const splits = Object.entries(weights.splitClasses);
  assert.equal(splits.length > 0, true);
  for (const [className, methods] of splits) {
    assert.equal(Object.hasOwn(weights.classes, className), true);
    assert.equal(Object.keys(methods).length > 1, true);
    for (const [methodName, value] of Object.entries(methods)) {
      assert.match(methodName, /^[A-Za-z0-9_]+$/);
      assert.equal(Number.isInteger(value), true);
      assert.equal(value >= 0, true);
    }
  }
  const attack = splitUnitsFor('OidcAttackRateLimitDatabaseContractTests', weights);
  assert.equal(attack.length, 8);
  assert.equal(attack.some((unit) => unit.methodName === 'DisconnectedProtection_FailsTheSameBudgetAssertion'), true);
});

function splitUnitsFor(shortName, weights) {
  const className = 'SignaCore.Tests.Integration.' + shortName;
  const methods = weights.splitClasses[className];
  const tests = Object.keys(methods).map((method) => className + '.' + method + '(case: 1)');
  return partitionDatabaseContractShards(tests, 2, weights).flatMap((shard) => shard.units);
}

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
