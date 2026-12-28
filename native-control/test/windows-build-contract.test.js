import assert from 'node:assert/strict';
import { globSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { capabilities, capabilitySignatures } from '../src/capabilities.js';

const binding = JSON.parse(
  readFileSync(new URL('../binding.gyp', import.meta.url), 'utf8'),
);
const nativeControlPackage = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
);
const nativeBuildVerifier = readFileSync(
  new URL('../scripts/verify-build.mjs', import.meta.url),
  'utf8',
).replaceAll('\r\n', '\n');
const nativeAddon = readFileSync(
  new URL('../src/addon.cc', import.meta.url),
  'utf8',
).replaceAll('\r\n', '\n');
const nativeProvenance = readFileSync(
  new URL('../src/native-provenance.js', import.meta.url),
  'utf8',
).replaceAll('\r\n', '\n');
const workflow = readFileSync(
  new URL('../../.github/workflows/ci.yml', import.meta.url),
  'utf8',
).replaceAll('\r\n', '\n');
const workflowContract = YAML.parse(workflow);
const rootPackage = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
);
const nativeControlReadme = readFileSync(
  new URL('../README.md', import.meta.url),
  'utf8',
).replaceAll('\r\n', '\n');
const dockerBotReadme = readFileSync(
  new URL('../../deploy/docker/bot/README.md', import.meta.url),
  'utf8',
).replaceAll('\r\n', '\n');
const nativeTargets = ['linux-x64', 'linux-arm64', 'win32-x64'];
const nativeBuildFiles = [
  'native_control.node',
  'native-control.manifest.json',
];
const nativeArtifactRerunWindowDays = 7;
const trustedPromotionRepository = 'kogangdon/gjc-remote';
const trustedPromotionEvent = 'push';
const trustedPromotionRef = 'refs/heads/main';

test('native source package, verifier, and signed metadata use only contract 5 revision 3', () => {
  assert.equal(nativeControlPackage.version, '2.1.0');
  assert.deepEqual(nativeControlPackage.nativeControlContract, {
    version: 5,
    revision: 3,
    napi: 8,
    platforms: nativeTargets,
  });
  assert.deepEqual(nativeControlPackage.dependencies, {
    '@gjc-remote/shared': '0.4.0-rc.16',
    dotenv: '16.6.1',
    'jsonc-parser': '3.3.1',
    semver: '7.8.5',
    tar: '7.5.22',
  });

  assert.match(nativeBuildVerifier, /const nativeContractVersion = 5;/);
  assert.match(nativeBuildVerifier, /const nativeContractRevision = 3;/);
  assert.match(nativeBuildVerifier, /const nativeNapiVersion = 8;/);
  assert.match(nativeBuildVerifier, /packageJson\.version !== '2\.1\.0'/);
  assert.match(nativeBuildVerifier, /plan_win32_service_resource: \['name', 'serviceRole', 'launch', 'applicationManifestFingerprint', 'phase', 'roles'\]/);
  assert.match(nativeBuildVerifier, /create_win32_service_disabled: \['name', 'serviceRole', 'launch', 'servicePassword', 'roles'\]/);
  assert.match(nativeBuildVerifier, /configure_win32_service_launch: \['serviceHandle', 'expectedConfigFingerprint', 'expectedRuntimeFingerprint', 'launch'\]/);
  for (const capability of [
    'plan_service_artifact_location',
    'resolve_service_artifact_location',
    'open_service_external_root',
    'read_service_external_object',
    'read_win32_boot_clock',
    'observe_self_process_epoch',
    'read_self_service_config',
  ]) assert.ok(nativeBuildVerifier.includes(`'${capability}'`), `${capability} must be in the exact build ABI`);

  assert.match(nativeProvenance, /const nativeContractVersion = 5;/);
  assert.match(nativeProvenance, /const nativeNapiVersion = 8;/);
  assert.match(nativeProvenance, /packageJson\.version !== '2\.1\.0'/);
  assert.match(nativeProvenance, /contractVersion: nativeContractVersion/);
  assert.match(nativeProvenance, /contract\?\.contractVersion === nativeContractVersion/);
  assert.match(nativeProvenance, /verifyPinnedNativeBuildManifest\(input\)/);
  assert.doesNotMatch(nativeProvenance, /contractVersion: 4|contractVersion === 4/);
  assert.doesNotMatch(nativeBuildVerifier, /contractVersion: 4|version: 4, revision: 4|contract: v4/);
});

function namedStep(job, name) {
  const matches = job.steps.filter((step) => step.name === name);
  assert.equal(matches.length, 1, `expected one "${name}" step`);
  return matches[0];
}

function blockScalarLines(value) {
  return value.trim().split('\n');
}

function nativeFunctionBody(signature) {
  const start = nativeAddon.indexOf(signature);
  assert.notEqual(start, -1, `native addon must contain ${signature}`);
  const opening = nativeAddon.indexOf('{', start);
  assert.notEqual(opening, -1, `${signature} must have a function body`);
  let depth = 0;
  for (let index = opening; index < nativeAddon.length; index += 1) {
    if (nativeAddon[index] === '{') depth += 1;
    if (nativeAddon[index] === '}' && --depth === 0) {
      return nativeAddon.slice(start, index + 1);
    }
  }
  assert.fail(`${signature} has an unterminated function body`);
}

function evaluateConjunctiveWorkflowCondition(condition, context) {
  const wrappedExpression = condition.match(/^\$\{\{\s*(.*?)\s*\}\}$/);
  assert.ok(wrappedExpression, `invalid workflow condition: ${condition}`);

  return wrappedExpression[1].split(/\s*&&\s*/).every((term) => {
    if (term === 'success()') {
      return context.dependenciesSucceeded;
    }

    const comparison = term.match(
      /^github\.(repository|event_name|ref) == '([^']+)'$/,
    );
    assert.ok(comparison, `unsupported workflow condition term: ${term}`);
    const actual = {
      repository: context.repository,
      event_name: context.eventName,
      ref: context.ref,
    }[comparison[1]];
    return actual === comparison[2];
  });
}

function aggregateGateAccepts({
  repository,
  eventName,
  ref,
  buildResult = 'success',
  suiteResult = 'success',
  botContainerResult = 'success',
  daemonContainerResult = 'success',
  promotionResult,
}) {
  return [
    buildResult,
    suiteResult,
    botContainerResult,
    daemonContainerResult,
  ].every((result) => result === 'success')
    && (
      (eventName === 'pull_request' && promotionResult === 'skipped')
      || (
        repository === trustedPromotionRepository
        && eventName === trustedPromotionEvent
        && ref === trustedPromotionRef
        && promotionResult === 'success'
      )
    );
}

test('Windows Release build replaces inherited options with deterministic linker flags', () => {
  const target = binding.targets.find(({ target_name: name }) => (
    name === 'native_control'
  ));
  assert.ok(target);

  const settings = target.configurations.Release.msvs_settings;
  assert.deepEqual(
    settings.VCCLCompilerTool['AdditionalOptions='],
    [],
  );
  assert.deepEqual(
    settings.VCLibrarianTool['AdditionalOptions='],
    [],
  );
  assert.deepEqual(
    settings.VCLinkerTool['AdditionalOptions='],
    ['/Brepro', '/PDBALTPATH:%_PDB%'],
  );

  for (const tool of [
    settings.VCCLCompilerTool,
    settings.VCLibrarianTool,
    settings.VCLinkerTool,
  ]) {
    assert.equal(tool.AdditionalOptions, undefined);
  }
});

test('Windows inventory paths share the OS-drive base and stay separate from service paths', () => {
  const inventoryBase = nativeFunctionBody('bool ResolveWindowsInventoryBasePath(');
  assert.match(inventoryBase, /ResolveWindowsSystemDriveRoot\(&system_drive_root\)/);
  assert.match(inventoryBase, /system_drive_root \+ "gjc-remote"/);
  assert.match(inventoryBase, /"\\\\native-reader" : "\\\\native"/);

  assert.match(
    nativeFunctionBody('bool InventoryPath('),
    /ResolveWindowsInventoryBasePath\(InventoryParentProfile\(profile\), &base\)/,
  );
  const inventoryRoot = nativeFunctionBody('napi_value ResolveInventoryStateRootWindows(');
  assert.match(inventoryRoot, /ResolveWindowsInventoryBasePath\(profile, &base\)/);
  assert.match(inventoryRoot, /base \+ "\\\\" \+ host/);
  assert.match(
    nativeFunctionBody('bool VerifyInventoryBaseWindows('),
    /ResolveWindowsInventoryBasePath\(parent_profile, &base\)/,
  );
  const parentOpen = nativeFunctionBody('bool OpenInventoryParentBoundWindows(');
  assert.match(parentOpen, /ResolveWindowsInventoryBasePath\(parent_profile, &base_path\)/);
  assert.match(parentOpen, /path\.rfind\(base_path \+ "\\\\", 0\)/);
  assert.match(parentOpen, /OpenWindowsPathNoFollow\(base_path/);
  assert.match(parentOpen, /OpenWindowsRelative\(base, host/);

  const serviceRoot = nativeFunctionBody('bool ResolveServiceStoreRoot(');
  assert.match(serviceRoot, /ResolveWindowsSystemDriveRoot\(&system_drive_root\)/);
  assert.match(serviceRoot, /system_drive_root \+ "gjc-remote"/);
  assert.match(serviceRoot, /"service-control"/);
  assert.match(serviceRoot, /"\\\\supervisors"/);
  assert.match(serviceRoot, /"\/var\/lib\/gjc-remote"/);
  assert.match(serviceRoot, /"\/opt\/gjc-remote"/);
});

test('CI promotes target-preserving signing inputs only for successful main pushes', () => {
  const { jobs } = workflowContract;
  const { build, suite } = jobs;
  assert.deepEqual(workflowContract.on.push.branches, ['main']);
  assert.deepEqual(workflowContract.on.pull_request.branches, ['main']);
  const expectedLegs = [
    { os: 'ubuntu-latest', target: 'linux-x64' },
    { os: 'ubuntu-24.04-arm', target: 'linux-arm64' },
    { os: 'windows-latest', target: 'win32-x64' },
  ];
  assert.equal(build.strategy['fail-fast'], false);
  assert.deepEqual(build.strategy.matrix, { include: expectedLegs });
  assert.deepEqual(expectedLegs.map(({ target }) => target), nativeTargets);

  const stage = namedStep(
    build,
    'Stage unsigned native-control build output',
  );
  assert.equal(stage.uses, 'actions/upload-artifact@v4');
  assert.equal(
    stage.with.name,
    'native-control-staging-${{ matrix.target }}',
  );
  assert.equal(stage.with['if-no-files-found'], 'error');
  assert.equal(stage.with.overwrite, true);
  assert.equal(
    stage.with['retention-days'],
    nativeArtifactRerunWindowDays,
  );
  assert.deepEqual(blockScalarLines(stage.with.path), nativeBuildFiles.map(
    (file) => `native-control/build/Release/${file}`,
  ));
  assert.equal(stage.if, undefined);
  const buildStep = namedStep(build, 'Build native-control addon');
  const pack = namedStep(build, 'Pack the native-control build for the suite jobs');
  const relay = namedStep(build, 'Relay the native-control build to the suite jobs');
  assert.equal(pack.run, 'tar -cf native-control-build.tar native-control/build');
  assert.equal(relay.with.path, 'native-control-build.tar');
  assert.equal(relay.with.overwrite, true);
  assert.deepEqual(
    build.steps.slice(build.steps.indexOf(buildStep)),
    [buildStep, stage, pack, relay],
    'nothing may change the build output between the build and its uploads',
  );

  // Each platform runs every group, on the bytes of its one build.
  assert.equal(suite.needs, 'build');
  assert.equal(suite.if, undefined);
  assert.equal(suite.strategy['fail-fast'], false);
  assert.deepEqual(suite.strategy.matrix, {
    os: expectedLegs.map(({ os }) => os),
    group: ['packages', 'native-control-1', 'native-control-2'],
    include: expectedLegs,
  });
  assert.ok(suite.steps.every(
    (step) => !/\brun build\b|node-gyp(\.js)? (re)?build/.test(step.run ?? ''),
  ), 'suite jobs must not rebuild the tested addon');
  assert.deepEqual(namedStep(suite, 'Download the native-control build').with, {
    name: 'native-control-build-${{ matrix.target }}',
  });
  assert.deepEqual(namedStep(suite, 'Download staged native-control build output').with, {
    name: 'native-control-staging-${{ matrix.target }}',
    path: '${{ runner.temp }}/native-control-staging',
  });
  const restore = namedStep(suite, 'Restore the build and require the staged bytes');
  assert.equal(restore.if, undefined);
  assert.equal(restore.shell, 'bash');
  assert.deepEqual(blockScalarLines(restore.run), [
    'rm -rf native-control/build',
    'tar -xf native-control-build.tar',
    'rm native-control-build.tar',
    ...nativeBuildFiles.map((file) => (
      `cmp native-control/build/Release/${file} "$RUNNER_TEMP/native-control-staging/${file}"`
    )),
  ]);

  // The groups must add up to the root `npm test`.
  assert.equal(rootPackage.scripts.test, 'npm run test:scripts && npm run test --workspaces --if-present');
  const otherWorkspaces = rootPackage.workspaces.filter((name) => name !== 'native-control');
  // Part 1 names files and part 2 negates the same names, so together they are
  // the package's `test/*.test.js`, whatever files are added later.
  assert.equal(nativeControlPackage.scripts.test, 'node --test test/*.test.js');
  const partOne = namedStep(suite, 'Test native-control, part 1 of 2').run;
  const slowFiles = partOne.match(/"test\/@\(([a-z0-9|-]+)\)\.test\.js"/)?.[1];
  assert.ok(slowFiles, 'part 1 must name its files');
  const partPatterns = ['@', '!'].map((operator) => `test/${operator}(${slowFiles}).test.js`);
  const nativeRoot = fileURLToPath(new URL('..', import.meta.url));
  const testFiles = (pattern) => globSync(pattern, { cwd: nativeRoot }).sort();
  assert.deepEqual(
    testFiles(partPatterns[0]).map((file) => file.replaceAll('\\', '/')),
    slowFiles.split('|').map((name) => `test/${name}.test.js`).sort(),
    'every file named for part 1 must exist',
  );
  assert.deepEqual(
    partPatterns.flatMap(testFiles).sort(),
    testFiles('test/*.test.js'),
    'the two parts must run every test file exactly once',
  );
  const expectedGroups = [
    [
      'packages',
      `npm run test:scripts && npm run test ${otherWorkspaces.map((name) => `--workspace ${name}`).join(' ')}`,
    ],
    ...partPatterns.map((pattern, index) => [
      `native-control-${index + 1}`,
      `node --test "${pattern}"`,
    ]),
  ];
  const testSteps = suite.steps.filter((step) => step.name?.startsWith('Test '));
  const restoreIndex = suite.steps.indexOf(restore);
  assert.deepEqual(
    suite.steps.slice(restoreIndex, restoreIndex + 1 + testSteps.length),
    [restore, ...testSteps],
    'only test steps may follow the restore, so nothing rebuilds before them',
  );
  assert.deepEqual(
    testSteps.map((step) => [step.if, step.run]),
    expectedGroups.map(([group, run]) => [`matrix.group == '${group}'`, run]),
  );
  assert.deepEqual(
    testSteps.map((step) => step['working-directory']),
    [undefined, 'native-control', 'native-control'],
  );
  for (const step of testSteps) {
    assert.ok(suite.steps.indexOf(restore) < suite.steps.indexOf(step));
    assert.equal(step['continue-on-error'], undefined);
    // Git Bash on Windows would add backup and restore privileges.
    assert.equal(step.shell, undefined);
  }

  // This file runs in part 2, so it cannot report that part 2 stopped running.
  const contractCheck = namedStep(
    suite,
    'Check the CI job contract outside the native-control parts',
  );
  assert.equal(contractCheck.if, "matrix.os == 'ubuntu-latest' && matrix.group == 'packages'");
  assert.equal(contractCheck.run, 'node --test native-control/test/windows-build-contract.test.js');
  assert.equal(contractCheck['continue-on-error'], undefined);

  // The disposable-account lane and the history guard run once per workflow.
  const allSteps = Object.values(jobs).flatMap((job) => job.steps);
  for (const [name, condition] of [
    [
      'Verify canonical Windows inventory provisioning',
      "runner.os == 'Windows' && matrix.target == 'win32-x64' && matrix.group == 'packages'",
    ],
    ['Guard changelog history', "matrix.os == 'ubuntu-latest' && matrix.group == 'packages'"],
  ]) {
    const step = namedStep(suite, name);
    assert.equal(allSteps.filter((candidate) => candidate.name === name).length, 1);
    assert.equal(step.if, condition);
    assert.ok(suite.steps.indexOf(step) > suite.steps.indexOf(testSteps.at(-1)));
  }

  const promotion = jobs['promote-native-control-signing-inputs'];
  const requiredDependencies = [
    'build',
    'suite',
    'bot-container-contract',
    'daemon-container-contract',
  ];
  assert.deepEqual(promotion.needs, requiredDependencies);
  assert.equal(
    promotion.if,
    "${{ success() && github.repository == 'kogangdon/gjc-remote'"
      + " && github.event_name == 'push'"
      + " && github.ref == 'refs/heads/main' }}",
  );
  for (const [
    repository,
    eventName,
    ref,
    dependenciesSucceeded,
    expected,
  ] of [
    [
      trustedPromotionRepository,
      'pull_request',
      'refs/pull/246/merge',
      true,
      false,
    ],
    [
      trustedPromotionRepository,
      trustedPromotionEvent,
      trustedPromotionRef,
      true,
      true,
    ],
    [
      'untrusted/fork',
      trustedPromotionEvent,
      trustedPromotionRef,
      true,
      false,
    ],
    [
      trustedPromotionRepository,
      trustedPromotionEvent,
      'refs/heads/release-candidate',
      true,
      false,
    ],
    [
      trustedPromotionRepository,
      trustedPromotionEvent,
      trustedPromotionRef,
      false,
      false,
    ],
  ]) {
    assert.equal(evaluateConjunctiveWorkflowCondition(promotion.if, {
      dependenciesSucceeded,
      repository,
      eventName,
      ref,
    }), expected);
  }
  assert.deepEqual(promotion.needs, requiredDependencies);
  assert.equal(promotion['runs-on'], 'ubuntu-latest');
  assert.equal(promotion.strategy['fail-fast'], false);
  assert.deepEqual(promotion.strategy.matrix.target, nativeTargets);
  assert.deepEqual(promotion.steps.map(({ name }) => name), [
    'Download staged native-control build output',
    'Publish unsigned native-control signing input',
  ]);

  const download = namedStep(
    promotion,
    'Download staged native-control build output',
  );
  assert.equal(download.uses, 'actions/download-artifact@v4');
  assert.deepEqual(download.with, {
    name: 'native-control-staging-${{ matrix.target }}',
    path: '${{ runner.temp }}/native-control-staging/${{ matrix.target }}',
  });

  const publish = namedStep(
    promotion,
    'Publish unsigned native-control signing input',
  );
  assert.equal(publish.uses, 'actions/upload-artifact@v4');
  assert.equal(
    publish.with.name,
    'native-control-unsigned-${{ matrix.target }}',
  );
  assert.equal(publish.with['if-no-files-found'], 'error');
  assert.equal(
    publish.with['retention-days'],
    nativeArtifactRerunWindowDays,
  );
  assert.equal(
    stage.with['retention-days'],
    publish.with['retention-days'],
    'staging must remain available for the full signing-input rerun window',
  );
  assert.deepEqual(blockScalarLines(publish.with.path), nativeBuildFiles.map(
    (file) => (
      '${{ runner.temp }}/native-control-staging/'
      + `\${{ matrix.target }}/${file}`
    ),
  ));

  const renderTarget = (template, target) => (
    template.replace('${{ matrix.target }}', target)
  );
  assert.deepEqual(
    nativeTargets.map((target) => renderTarget(stage.with.name, target)),
    nativeTargets.map((target) => `native-control-staging-${target}`),
  );
  assert.deepEqual(
    promotion.strategy.matrix.target.map(
      (target) => renderTarget(publish.with.name, target),
    ),
    nativeTargets.map((target) => `native-control-unsigned-${target}`),
  );

  const nativeArtifactUploads = Object.entries(jobs).flatMap(
    ([jobName, job]) => job.steps
      .filter((step) => (
        step.uses === 'actions/upload-artifact@v4'
        && step.with?.name?.startsWith('native-control-')
      ))
      .map((step) => ({
        jobName,
        name: step.with.name,
        retentionDays: step.with['retention-days'],
      })),
  );
  assert.deepEqual(nativeArtifactUploads, [
    {
      jobName: 'build',
      name: 'native-control-staging-${{ matrix.target }}',
      retentionDays: nativeArtifactRerunWindowDays,
    },
    {
      jobName: 'build',
      name: 'native-control-build-${{ matrix.target }}',
      retentionDays: nativeArtifactRerunWindowDays,
    },
    {
      jobName: 'promote-native-control-signing-inputs',
      name: 'native-control-unsigned-${{ matrix.target }}',
      retentionDays: nativeArtifactRerunWindowDays,
    },
  ]);

  const aggregateGate = jobs.test;
  assert.equal(aggregateGate.if, 'always()');
  assert.deepEqual(aggregateGate.needs, [
    ...requiredDependencies,
    'promote-native-control-signing-inputs',
  ]);
  assert.deepEqual(
    [...aggregateGate.needs].sort(),
    Object.keys(jobs).filter((name) => name !== 'test').sort(),
    'the required check must depend on every other job',
  );
  const gateRun = namedStep(
    aggregateGate,
    'Require every matrix leg to succeed',
  ).run;
  for (const dependency of requiredDependencies) {
    assert.ok(gateRun.includes(
      `test "\${{ needs.${dependency}.result }}" = "success"`,
    ));
  }
  assert.ok(gateRun.includes([
    'if [[ "${{ github.event_name }}" == "pull_request" ]]; then',
    '  test "${{ needs.promote-native-control-signing-inputs.result }}" = "skipped"',
    'else',
    '  test "${{ github.repository }}" = "kogangdon/gjc-remote"',
    '  test "${{ github.event_name }}" = "push"',
    '  test "${{ github.ref }}" = "refs/heads/main"',
    '  test "${{ needs.promote-native-control-signing-inputs.result }}" = "success"',
    'fi',
  ].join('\n')));

  const pullRequestGate = {
    repository: trustedPromotionRepository,
    eventName: 'pull_request',
    ref: 'refs/pull/246/merge',
    promotionResult: 'skipped',
  };
  assert.equal(aggregateGateAccepts(pullRequestGate), true);
  for (const failedResult of [
    'buildResult',
    'suiteResult',
    'botContainerResult',
    'daemonContainerResult',
  ]) {
    for (const result of ['failure', 'cancelled', 'skipped']) {
      assert.equal(
        aggregateGateAccepts({ ...pullRequestGate, [failedResult]: result }),
        false,
        `pull request must reject ${failedResult}=${result}`,
      );
    }
  }
  assert.equal(aggregateGateAccepts({
    ...pullRequestGate,
    promotionResult: 'success',
  }), false);

  const mainPushGate = {
    repository: trustedPromotionRepository,
    eventName: trustedPromotionEvent,
    ref: trustedPromotionRef,
    promotionResult: 'success',
  };
  assert.equal(aggregateGateAccepts(mainPushGate), true);
  assert.equal(aggregateGateAccepts({
    ...mainPushGate,
    promotionResult: 'skipped',
  }), false);
  assert.equal(aggregateGateAccepts({
    ...mainPushGate,
    repository: 'untrusted/fork',
  }), false);
  assert.equal(aggregateGateAccepts({
    ...mainPushGate,
    ref: 'refs/heads/release-candidate',
  }), false);
});

test('signing instructions require trusted main-push provenance and authorization', () => {
  const signingArtifactNames = [
    'native-control-unsigned-linux-x64',
    'native-control-unsigned-linux-arm64',
    'native-control-unsigned-win32-x64',
  ];
  for (const source of [nativeControlReadme, dockerBotReadme]) {
    const documentation = source.replace(/\s+/g, ' ');
    for (const artifactName of signingArtifactNames) {
      assert.match(documentation, new RegExp(`\`${artifactName}\``));
    }
    assert.match(
      documentation,
      /staging artifacts[\s\S]{0,200}must never\s+be signed/i,
    );
    assert.match(
      documentation,
      /overall CI\s+workflow conclusion of `success`/i,
    );
    assert.match(documentation, /trusted repository `kogangdon\/gjc-remote`/i);
    assert.match(documentation, /event is exactly `push`/i);
    assert.match(documentation, /exact source commit/i);
    assert.match(documentation, /source ref is exactly `refs\/heads\/main`/i);
    assert.match(documentation, /explicit release authorization/i);
    assert.match(
      documentation,
      /successful `pull_request` workflow[\s\S]{0,200}(?:not|neither)[\s\S]{0,100}release provenance/i,
    );
    assert.match(
      documentation,
      /supported artifact-backed rerun window is seven days/i,
    );
    assert.match(
      documentation,
      /staging artifact has expired[\s\S]{0,300}`Re-run all jobs`/i,
    );
    assert.match(
      documentation,
      /promotion-only[\s\S]{0,100}(?:is\s+not supported|unsupported)/i,
    );
  }

  for (const target of nativeTargets) {
    assert.match(
      nativeControlReadme,
      new RegExp(`\`native-control-staging-${target}\``),
    );
  }

  assert.match(
    dockerBotReadme,
    /separate Windows promotion\s+publishes `native-control-unsigned-win32-x64`/,
  );
  assert.match(
    dockerBotReadme,
    /that bundle is not compatible\s+with\s+this Linux-only Docker image/,
  );
  assert.doesNotMatch(
    dockerBotReadme,
    /native-control-unsigned-\{X64\|ARM64\}/,
  );
});

test('build verifier capability list and signatures match the public capability contract', () => {
  const listStart = nativeBuildVerifier.indexOf('const capabilities = [');
  const signatureStart = nativeBuildVerifier.indexOf('const capabilitySignatures = {');
  assert.ok(listStart > 0 && signatureStart > listStart);
  const listSource = nativeBuildVerifier.slice(listStart, signatureStart);
  const signatureSource = nativeBuildVerifier.slice(signatureStart, nativeBuildVerifier.indexOf('\n};', signatureStart));
  const verifierCapabilities = [...listSource.matchAll(/'([a-z0-9_]+)'/g)].map((match) => match[1]);
  const verifierSignatures = Object.fromEntries(
    [...signatureSource.matchAll(/([a-z0-9_]+):\s*\[([^\]]*)\]/g)].map((match) => [
      match[1],
      [...match[2].matchAll(/'([A-Za-z0-9_]+)'/g)].map((arg) => arg[1]),
    ]),
  );
  assert.deepEqual(verifierCapabilities, [...capabilities]);
  assert.deepEqual(
    verifierSignatures,
    Object.fromEntries(Object.entries(capabilitySignatures).map(([name, args]) => [name, [...args]])),
  );
});
