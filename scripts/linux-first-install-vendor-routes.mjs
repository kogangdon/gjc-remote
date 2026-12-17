// Offline qualification of exact reviewed vendor files, not a JavaScript
// reachability theorem or execution approval. The caller supplies Babel 7.29.7
// Program data parsed from these same bytes, pins the selected package.json
// bytes/format/entrypoint independently, and resolves every returned load.
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { isAbsolute, join, parse as parsePath, posix, resolve, sep } from 'node:path';

const pins = new Map([
  ['node_modules/jsonc-parser/lib/umd/main.js', {
    kind: 'umd', version: '3.3.1', byteLength: 11059,
    sourceSha256: '6dc132e2e792a9616688ff93d10dd671c1fbcfa3301d76bff3e81193d049337d',
    astSha256: '1d09d720612e2d7bba0956a2aa612e00c7e808043da3d2195f9a8800f4fb68f0',
  }],
  ['node_modules/jsonc-parser/lib/umd/impl/edit.js', {
    kind: 'umd', version: '3.3.1', byteLength: 10061,
    sourceSha256: '9ecd115039cf7a478f223e4a9649170c7f5e8fd8016df1b267723b57553f9483',
    astSha256: '46bf7b013250a6577469530d0d4308e6563e915c9cc65044ac862bfc4560e8d4',
  }],
  ['node_modules/jsonc-parser/lib/umd/impl/format.js', {
    kind: 'umd', version: '3.3.1', byteLength: 12888,
    sourceSha256: 'f9e468e436bf1014a4395b1ac70374edb918739ba90b19e6e6a22ca0214564a9',
    astSha256: '5557040a311888c84c46c6fcfb45710b18c7d1c457bf2be4c681de33a272b00e',
  }],
  ['node_modules/jsonc-parser/lib/umd/impl/parser.js', {
    kind: 'umd', version: '3.3.1', byteLength: 29455,
    sourceSha256: 'a35db1bfb9631dcba643fa42972e9ebe2a318b4de3cac239d29081577a43d688',
    astSha256: 'b9d1ffc341d9740ed8759ce7ea5da559986819025be6197675b2c0cb043bd71a',
  }],
  ['node_modules/jsonc-parser/lib/umd/impl/scanner.js', {
    kind: 'umd', version: '3.3.1', byteLength: 21446,
    sourceSha256: '581d82c4f1aa84b0605369c01f414fb0164ee462e03daa298cb960076a2a9e82',
    astSha256: 'b7b2b7c4c7a08256ccd18ca6cbc8ffd038c990db513d7486dc9cc026630e8d6c',
  }],
  ['node_modules/jsonc-parser/lib/umd/impl/string-intern.js', {
    kind: 'umd', version: '3.3.1', byteLength: 1663,
    sourceSha256: 'e590d27909a7c132382fbf9b8c4668054ab425734c1e0789753063356826c30f',
    astSha256: '83ce4a738c6ee7151a7ee60c5124c212ca159f81edecfbb06d37d8780dfc2d1e',
  }],
  ['node_modules/tar/dist/esm/index.min.js', {
    kind: 'esm', version: '7.5.22', byteLength: 84473,
    sourceSha256: '1902a2a0b8cc2771f7e2aa0a855e9215a2d1023b1345fd504d28eb9c420c958c',
    astSha256: 'b9f2baf0b42c53d02984093b2c11dec21310f3f8cb65897d1b203e81b5e3c215',
  }],
  ['node_modules/ws/lib/buffer-util.js', {
    kind: 'ws', version: '8.21.0', byteLength: 3056,
    sourceSha256: '8b0a45739132f82e25ea13163780abf547ccfe989267f3eb7abb475beec92da3',
    astSha256: '6b788bbf46198456786f4d862808a732b98b4648591ea0595b4c8bd34545ef87',
  }],
  ['node_modules/ws/lib/validation.js', {
    kind: 'ws', version: '8.21.0', byteLength: 3903,
    sourceSha256: '41ce8e83d0d434132e1704895fedb91f6703a701b42d91c80954ab29b2845593',
    astSha256: '308c730bce025fdfe4869d45e1339fe97e13d76e844b0ba0967b13a4d4692835',
  }],
]);
const cosmetic = new Set(['loc', 'extra', 'comments', 'leadingComments', 'trailingComments', 'innerComments']);
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const identifier = (node, name) => node?.type === 'Identifier' && node.name === name;
const member = (node, object, property) => node?.type === 'MemberExpression' && !node.computed &&
  identifier(node.object, object) && identifier(node.property, property);

function checked(input) {
  const pin = pins.get(input?.path);
  if (!pin) return null;
  const refuse = (reason, node) => {
    const offset = Number.isSafeInteger(node?.start) && node.start >= 0 ? { offset: node.start } : {};
    const unresolved = Object.freeze([{ root: 'controller', path: input.path, reason, ...offset }]);
    throw Object.assign(new Error('FIRST_INSTALL_CLOSURE_INCOMPLETE'), {
      code: 'FIRST_INSTALL_CLOSURE_INCOMPLETE', path: input.path, reason, ...offset,
      missing: Object.freeze([reason]), unresolved,
    });
  };
  if (input.packageVersion !== pin.version) refuse('vendor-package-version-pin');
  if (input.nodeVersion !== '26.12.1') refuse('vendor-node-version-pin');
  if (!(input.sourceBytes instanceof Uint8Array) || input.sourceBytes.byteLength !== pin.byteLength ||
      digest(input.sourceBytes) !== pin.sourceSha256) refuse('vendor-source-bytes-pin');
  const { program } = input;
  if (program?.type !== 'Program' || program.start !== 0 ||
      program.end !== Buffer.from(input.sourceBytes).toString('utf8').length || !Array.isArray(program.body)) {
    refuse('vendor-program-shape', program);
  }
  // Pin every semantic field and UTF-16 span, not just a few attractive tokens.
  // Parser location/comment/raw-spelling metadata is irrelevant; raw source
  // spelling is separately pinned above. Sorting avoids object-key-order ties.
  let values = 0;
  const shape = (value, depth = 0) => {
    if (++values > 500000 || depth > 256) refuse('vendor-ast-bound', value);
    if (Array.isArray(value)) {
      if (value.length > 100000) refuse('vendor-ast-bound');
      return value.map((item) => shape(item, depth + 1));
    }
    if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value)
      .filter((key) => !cosmetic.has(key) && value[key] !== undefined).sort()
      .map((key) => [key, shape(value[key], depth + 1)]));
    if (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) refuse('vendor-ast-value');
    return value;
  };
  if (digest(JSON.stringify(shape(program))) !== pin.astSha256) refuse('vendor-ast-pin', program);
  const rows = [], pending = [{ node: program, parent: null }], parents = new Map();
  while (pending.length) {
    const row = pending.pop(), { node } = row;
    rows.push(row); parents.set(node, row.parent);
    for (const [key, value] of Object.entries(node)) {
      if (cosmetic.has(key)) continue;
      if (Array.isArray(value)) {
        for (const item of value) if (item?.type) pending.push({ node: item, parent: node });
      } else if (value?.type) pending.push({ node: value, parent: node });
    }
  }
  return { pin, program, rows, parents, refuse };
}

function literalLoads({ pin, rows, refuse }) {
  const calls = [], loads = [];
  for (const { node } of rows) {
    if (node.type === 'ImportExpression' || node.callee?.type === 'Import' ||
        node.type.startsWith('Export') && node.source) refuse('vendor-unreviewed-load', node);
    if (node.type === 'ImportDeclaration') {
      if (pin.kind !== 'esm' || node.source?.type !== 'StringLiteral') refuse('vendor-unreviewed-import', node);
      loads.push({ offset: node.start, loader: 'import', specifier: node.source.value });
    }
    if (node.type === 'CallExpression' && identifier(node.callee, 'require')) {
      if (pin.kind === 'esm' || node.arguments.length !== 1 || node.arguments[0]?.type !== 'StringLiteral') {
        refuse('vendor-unreviewed-require', node);
      }
      calls.push(node);
      loads.push({ offset: node.start, loader: 'require', specifier: node.arguments[0].value });
    }
    if (identifier(node, 'eval') || identifier(node, 'Function')) refuse('vendor-evaluated-code', node);
  }
  loads.sort((a, b) => a.offset - b.offset);
  return { calls, loads };
}

function proveUmd(context, calls, loads) {
  const { program, rows, refuse } = context;
  const outer = program.body[0]?.expression, wrapper = outer?.callee, factory = outer?.arguments?.[0];
  const branch = wrapper?.body?.body?.[0], guard = branch?.test;
  const typeofObject = (node, test) => node?.type === 'BinaryExpression' && node.operator === '===' &&
    node.left?.type === 'UnaryExpression' && node.left.operator === 'typeof' && test(node.left.argument) &&
    node.right?.type === 'StringLiteral' && node.right.value === 'object';
  if (program.sourceType !== 'script' || program.body.length !== 1 || outer?.type !== 'CallExpression' ||
      outer.arguments.length !== 1 || wrapper.type !== 'FunctionExpression' || wrapper.params.length !== 1 ||
      !identifier(wrapper.params[0], 'factory') || wrapper.body.body.length !== 1 || branch.type !== 'IfStatement' ||
      guard?.type !== 'LogicalExpression' || guard.operator !== '&&' ||
      !typeofObject(guard.left, (node) => identifier(node, 'module')) ||
      !typeofObject(guard.right, (node) => member(node, 'module', 'exports')) ||
      factory?.type !== 'FunctionExpression' || factory.params.length !== 2 ||
      !identifier(factory.params[0], 'require') || !identifier(factory.params[1], 'exports')) {
    refuse('vendor-umd-commonjs-branch', outer);
  }
  const invoke = branch.consequent.body[0]?.declarations?.[0]?.init;
  const amd = branch.alternate?.consequent?.body?.[0]?.expression;
  if (invoke?.type !== 'CallExpression' || !identifier(invoke.callee, 'factory') || invoke.arguments.length !== 2 ||
      !identifier(invoke.arguments[0], 'require') || !identifier(invoke.arguments[1], 'exports') ||
      amd?.type !== 'CallExpression' || !identifier(amd.callee, 'define') || amd.arguments.length !== 2 ||
      amd.arguments[0]?.type !== 'ArrayExpression' || !identifier(amd.arguments[1], 'factory') ||
      JSON.stringify(amd.arguments[0].elements.map((node) => node?.type === 'StringLiteral' ? node.value : null)) !==
        JSON.stringify(['require', 'exports', ...loads.map((load) => load.specifier)])) {
    refuse('vendor-umd-factory-binding', branch);
  }
  // In the fixed Node CommonJS wrapper module.exports is initially an object;
  // the proven first branch passes that wrapper's require to the only factory.
  // AMD dependencies are data in the unselected alternate, not extra loads.
  const allowedRequire = new Set([invoke.arguments[0], factory.params[0], ...calls.map((node) => node.callee)]);
  const allowedFactory = new Set([wrapper.params[0], invoke.callee, amd.arguments[1]]);
  for (const { node } of rows) {
    if (identifier(node, 'require') && !allowedRequire.has(node) ||
        identifier(node, 'factory') && !allowedFactory.has(node)) refuse('vendor-umd-loader-escape', node);
  }
  for (const call of calls) if (call.start < factory.body.start || call.end > factory.body.end) {
    refuse('vendor-umd-require-outside-factory', call);
  }
}

function proveTar({ program, rows, parents, refuse }) {
  if (program.sourceType !== 'module') refuse('vendor-tar-esm-entrypoint', program);
  const alias = rows.find(({ node }) => node.type === 'VariableDeclarator' && identifier(node.id, 'Ds'))?.node;
  const init = alias?.init, test = init?.test;
  if (init?.type !== 'ConditionalExpression' || !identifier(init.consequent, 'process') ||
      test?.type !== 'LogicalExpression' || test.operator !== '&&' || !identifier(test.right, 'process') ||
      test.left?.type !== 'BinaryExpression' || test.left.operator !== '==' ||
      test.left.left?.type !== 'UnaryExpression' || test.left.left.operator !== 'typeof' ||
      !identifier(test.left.left.argument, 'process') || test.left.right?.value !== 'object' ||
      init.alternate?.type !== 'ObjectExpression' || init.alternate.properties.length !== 2 ||
      init.alternate.properties.some((property, index) => property.type !== 'ObjectProperty' || property.computed ||
        !identifier(property.key, ['stdout', 'stderr'][index]) || property.value?.type !== 'NullLiteral')) {
    refuse('vendor-tar-process-alias', alias);
  }
  const aliasGuards = new Set([test.left.left.argument, test.right, init.consequent]);
  const properties = new Set(['nextTick', 'env', 'platform', 'getuid', 'getgid', 'cwd', 'umask']);
  const aliasReads = [];
  for (const { node, parent } of rows) {
    if (identifier(node, 'require') || identifier(node, 'module')) refuse('vendor-tar-loader-reference', node);
    if (identifier(node, 'process') && !aliasGuards.has(node) &&
        !(parent?.type === 'MemberExpression' && parent.object === node && !parent.computed &&
          properties.has(parent.property.name))) refuse('vendor-tar-process-escape', node);
    if (identifier(node, 'Ds') && node !== alias.id) {
      const comparison = parents.get(parent);
      if (parent?.type !== 'MemberExpression' || parent.object !== node || parent.computed ||
          !['stdout', 'stderr'].includes(parent.property.name) || comparison?.type !== 'BinaryExpression' ||
          comparison.operator !== '===' || comparison.right !== parent) refuse('vendor-tar-alias-escape', node);
      aliasReads.push([node.start, parent.property.name]);
    }
  }
  if (JSON.stringify(aliasReads.sort((a, b) => a[0] - b[0])) !== JSON.stringify([[5795, 'stdout'], [5810, 'stderr']])) {
    refuse('vendor-tar-alias-reads', alias);
  }
}

function wsBranches(context, calls, loads) {
  const { program, rows, refuse } = context;
  if (program.sourceType !== 'script') refuse('vendor-ws-commonjs-entrypoint', program);
  const allowed = new Set(calls.map((node) => node.callee));
  for (const { node } of rows) if (identifier(node, 'require') && !allowed.has(node)) {
    refuse('vendor-ws-loader-escape', node);
  }
  const last = program.body.at(-1), validation = identifier(last?.test, 'isUtf8');
  const guarded = validation ? last.alternate : last, test = guarded?.test;
  const name = validation ? 'WS_NO_UTF_8_VALIDATE' : 'WS_NO_BUFFER_UTIL';
  if (guarded?.type !== 'IfStatement' || test?.type !== 'UnaryExpression' || test.operator !== '!' ||
      test.argument?.type !== 'MemberExpression' || test.argument.computed || !identifier(test.argument.property, name) ||
      !member(test.argument.object, 'process', 'env')) refuse('vendor-ws-optional-guard', guarded);
  const load = loads.find((site) => site.specifier === (validation ? 'utf-8-validate' : 'bufferutil'));
  const tryBlock = guarded.consequent?.body?.[0];
  const optionalCall = calls.find((node) => node.start === load?.offset);
  if (!load || !optionalCall || tryBlock?.type !== 'TryStatement' || optionalCall.start < tryBlock.block.start ||
      optionalCall.end > tryBlock.block.end || !tryBlock.handler) refuse('vendor-ws-optional-load', guarded);
  const guards = [];
  if (validation) {
    const provider = program.body[0]?.declarations?.[0];
    const property = provider?.id?.properties?.[0];
    if (provider?.id?.type !== 'ObjectPattern' || provider.id.properties.length !== 1 ||
        !identifier(property.key, 'isUtf8') || !identifier(property.value, 'isUtf8') ||
        provider.init?.type !== 'CallExpression' || !identifier(provider.init.callee, 'require') ||
        provider.init.arguments[0]?.value !== 'buffer') refuse('vendor-ws-builtin-binding', provider);
    guards.push({ offset: last.test.start, kind: 'builtin-export-falsy', specifier: 'buffer',
      exportName: 'isUtf8', providerOffset: provider.init.start });
  }
  guards.push({ offset: test.start, kind: 'environment-falsy', name });
  return [{ load: { ...load }, guards }];
}

function inspect(input) {
  const context = checked(input);
  if (!context) return null;
  const { calls, loads } = literalLoads(context);
  let branches = null;
  if (context.pin.kind === 'umd') proveUmd(context, calls, loads);
  else if (context.pin.kind === 'esm') proveTar(context);
  else branches = wsBranches(context, calls, loads);
  return { sourceSha256: context.pin.sourceSha256, loads, branches };
}

// No candidate code is imported/evaluated. Unknown paths use the caller's normal
// analysis; a recognized path with unknown bytes/AST/version refuses outright.
export function pinnedVendorPackagePath(path) {
  return pins.has(path) ? `${path.split('/').slice(0, 2).join('/')}/package.json` : null;
}

// Resolution semantics (main/type/exports/conditions) come from these exact
// rc.15 metadata bytes, not from a package version string.
export function verifyPinnedVendorMetadata(path, bytes) {
  const name = pinnedVendorPackagePath(path);
  if (name === null) return;
  const expected = {
    'node_modules/jsonc-parser/package.json': 'a7a9192caaac00d9330592f4fd572908bee037518128a0fc3db96d2cd652e2b5',
    'node_modules/tar/package.json': '31b18f4fb83ba7183f54fa9e2cdca610897108c37ba80570c2c6fa7ccf112d97',
    'node_modules/ws/package.json': '584ce6e7516587ba249dc910b0c04e2753f6b3f451fc3a5bc324f7735bdacc71',
  }[name];
  if (!Buffer.isBuffer(bytes) || digest(bytes) !== expected) {
    throw Object.assign(new Error('FIRST_INSTALL_CLOSURE_INCOMPLETE'), {
      code:'FIRST_INSTALL_CLOSURE_INCOMPLETE', missing:['vendor-package-bytes-pin'],
      unresolved:[{root:'controller',path:name,reason:'vendor-package-bytes-pin'}],
    });
  }
}

export function inspectPinnedVendorRoutes(input) {
  const result = inspect(input);
  return result ? { sourceSha256: result.sourceSha256, loads: result.loads } : null;
}

// Necessary branch conditions only: not evidence of runtime non-use or finite
// absence. Node's version, a caught error, and builder-local npm absence prove
// neither immutable builtin exports nor a complete enforced loader namespace.
// Consequently inspectPinnedVendorRoutes ALWAYS retains both optional requires.
export function describePinnedWsOptionalBranches(input) {
  if (pins.get(input?.path)?.kind !== 'ws') return null;
  const result = inspect(input);
  return { sourceSha256: result.sourceSha256, branches: result.branches };
}

const wsController = '/opt/gjc-first-install/g003-first-install-v1/controller';
const wsExtensions = ['.js', '.json', '.node'];
const absolutePosix = (path) => typeof path === 'string' && path.length <= 4096 && path.startsWith('/') &&
  posix.normalize(path) === path && !/[\\:\x00-\x20]/.test(path);
const sameStat = (left, right) => ['dev', 'ino', 'mode', 'nlink', 'size', 'mtimeNs', 'ctimeNs']
  .every((key) => left[key] === right[key]);

// Narrow conditional predicate, not a production graph exception. nodeSha256
// must be independently bound to the reviewed Node 26.12.1 build by the caller;
// copying measuredNodeSha256 back into that input supplies no such authority.
// namespace is a COMPLETE candidate / snapshot plus the fixed controller mount,
// not a collection of conveniently empty directories from the builder's home.
// No candidate executable, require.resolve, or loader hook is ever invoked.
export async function provePinnedWsPeerAbsence(input) {
  const context = checked(input);
  const { calls, loads } = context ? literalLoads(context) : { calls: [], loads: [] };
  const branch = context?.pin.kind === 'ws' ? wsBranches(context, calls, loads)[0] : null;
  const offset = branch?.load.offset, sourcePath = input?.path, specifier = input?.specifier;
  const nodeSha256 = input?.nodeSha256, controllerRoot = input?.controllerRoot;
  const refuse = (reason, detail = {}) => {
    throw Object.assign(new Error('FIRST_INSTALL_CLOSURE_INCOMPLETE'), {
      code: 'FIRST_INSTALL_CLOSURE_INCOMPLETE', path: sourcePath, reason,
      ...(Number.isSafeInteger(offset) ? { offset } : {}), missing: [reason],
      unresolved: [{ root: 'controller', path: sourcePath, reason,
        ...(Number.isSafeInteger(offset) ? { offset } : {}), ...detail }],
    });
  };
  if (!branch || specifier !== branch.load.specifier) refuse('vendor-ws-optional-peer');
  if (typeof nodeSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(nodeSha256)) {
    refuse('vendor-ws-independent-node-image-pin-required');
  }
  const suppliedEnvironment = input.environment;
  if (!suppliedEnvironment || typeof suppliedEnvironment !== 'object' || Array.isArray(suppliedEnvironment) ||
      ![null, Object.prototype].includes(Object.getPrototypeOf(suppliedEnvironment)) ||
      suppliedEnvironment.LANG !== 'C' || suppliedEnvironment.LC_ALL !== 'C' ||
      Object.keys(suppliedEnvironment).some((key) => !['LANG', 'LC_ALL', 'HOME'].includes(key)) ||
      Object.hasOwn(suppliedEnvironment, 'HOME') && !absolutePosix(suppliedEnvironment.HOME)) {
    refuse('vendor-ws-actual-clean-peer-environment-required');
  }
  const environment = { ...suppliedEnvironment }, sourceBytes = Buffer.from(input.sourceBytes);
  if (!Array.isArray(input.execArgv) || input.execArgv.length) refuse('vendor-ws-empty-peer-exec-argv-required');
  if (JSON.stringify(input.extensions) !== JSON.stringify(wsExtensions)) refuse('vendor-ws-loader-extensions');
  // Reviewed Node v26.12.1 cjs/loader.js _nodeModulePaths, _initPaths and
  // _findPath, with no VFS/package-map/hooks or mutated extension registry.
  const searchPaths = [];
  for (let directory = posix.dirname(`${wsController}/${sourcePath}`); ; directory = posix.dirname(directory)) {
    if (posix.basename(directory) !== 'node_modules') searchPaths.push(posix.join(directory, 'node_modules'));
    if (directory === '/') break;
  }
  if (Object.hasOwn(environment, 'HOME')) searchPaths.push(posix.join(environment.HOME, '.node_modules'),
    posix.join(environment.HOME, '.node_libraries'));
  searchPaths.push(`${wsController}/runtime/lib/node`);
  if (JSON.stringify(input.searchPaths) !== JSON.stringify(searchPaths)) refuse('vendor-ws-complete-ordered-search-paths');
  const suppliedNamespace = input.namespace;
  if (!Array.isArray(suppliedNamespace) || suppliedNamespace.length !== 2 || suppliedNamespace.some((mount) =>
    !mount || typeof mount !== 'object' || Object.keys(mount).sort().join(',') !== 'runtimeRoot,stagingRoot') ||
      !suppliedNamespace.some((mount) => mount.runtimeRoot === '/') ||
      !suppliedNamespace.some((mount) => mount.runtimeRoot === wsController && mount.stagingRoot === controllerRoot)) {
    refuse('vendor-ws-complete-candidate-namespace-required');
  }
  const namespace = suppliedNamespace.map((mount) => ({ ...mount }));
  if (process.platform !== 'linux' || !Number.isInteger(process.getuid?.()) || process.getuid() <= 0) {
    refuse('vendor-ws-nonroot-linux-inspection-required');
  }
  const io = async (operation, lookupPath) => {
    try { return await operation(); }
    catch (error) { refuse('vendor-ws-lookup-inaccessible', { lookupPath, filesystemCode: error?.code ?? 'UNKNOWN' }); }
  };
  for (const mount of namespace) {
    const root = mount.stagingRoot;
    if (typeof root !== 'string' || root.length > 4096 || !isAbsolute(root) || resolve(root) !== root || root === parsePath(root).root ||
        /[\x00-\x20]/.test(root) || await io(() => realpath(root), mount.runtimeRoot) !== root) {
      refuse('vendor-ws-canonical-staged-root', { lookupPath: mount.runtimeRoot });
    }
  }
  const [left, right] = namespace.map((mount) => mount.stagingRoot);
  if (left === right || left.startsWith(`${right}${sep}`) || right.startsWith(`${left}${sep}`)) {
    refuse('vendor-ws-overlapping-staged-roots');
  }
  const directories = new Map();
  let entries = 0, nameBytes = 0;
  const directoryEntries = async (path, lookupPath) => {
    if (directories.has(path)) return directories.get(path);
    if (directories.size >= 256) refuse('vendor-ws-lookup-bound');
    const before = await io(() => lstat(path, { bigint: true }), lookupPath);
    if (!before.isDirectory() || before.isSymbolicLink()) refuse('vendor-ws-nondirectory-ancestor', { lookupPath });
    const directory = await io(() => opendir(path, { bufferSize: 32 }), lookupPath), names = new Set();
    try {
      while (true) {
        const entry = await io(() => directory.read(), lookupPath);
        if (!entry) break;
        entries += 1; nameBytes += Buffer.byteLength(entry.name);
        if (entries > 100000 || nameBytes > 16 * 1024 * 1024) refuse('vendor-ws-lookup-bound');
        names.add(entry.name);
      }
    } finally { await io(() => directory.close(), lookupPath); }
    const after = await io(() => lstat(path, { bigint: true }), lookupPath);
    if (!sameStat(before, after)) refuse('vendor-ws-candidate-changed', { lookupPath });
    const value = { stat: before, names, lookupPath };
    directories.set(path, value);
    return value;
  };
  const locate = async (lookupPath) => {
    const mount = namespace.find((item) => item.runtimeRoot === wsController &&
      (lookupPath === wsController || lookupPath.startsWith(`${wsController}/`))) ??
      namespace.find((item) => item.runtimeRoot === '/');
    if (!mount || !absolutePosix(lookupPath)) refuse('vendor-ws-unmapped-lookup', { lookupPath });
    const relative = posix.relative(mount.runtimeRoot, lookupPath);
    const parts = relative ? relative.split('/') : [];
    let physical = mount.stagingRoot, logical = mount.runtimeRoot;
    for (const part of parts) {
      const parent = await directoryEntries(physical, logical);
      physical = join(physical, part); logical = posix.join(logical, part);
      if (!parent.names.has(part)) return { missingAt: logical };
      const stat = await io(() => lstat(physical, { bigint: true }), logical);
      if (stat.isSymbolicLink()) refuse('vendor-ws-symlink-lookup', { lookupPath: logical });
      if (logical === lookupPath) return { physical, stat };
      if (!stat.isDirectory()) refuse('vendor-ws-nondirectory-ancestor', { lookupPath: logical });
    }
    return { physical, stat: (await directoryEntries(physical, logical)).stat };
  };
  let mountAncestor = namespace.find((mount) => mount.runtimeRoot === '/').stagingRoot, logicalAncestor = '/';
  for (const part of wsController.slice(1).split('/')) {
    const parent = await directoryEntries(mountAncestor, logicalAncestor);
    mountAncestor = join(mountAncestor, part); logicalAncestor = posix.join(logicalAncestor, part);
    if (!parent.names.has(part)) refuse('vendor-ws-controller-mount-ancestors', { lookupPath: logicalAncestor });
    const stat = await io(() => lstat(mountAncestor, { bigint: true }), logicalAncestor);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      refuse('vendor-ws-controller-mount-ancestors', { lookupPath: logicalAncestor });
    }
  }
  const readCommitted = async (lookupPath, limit, bytes = null) => {
    const found = await locate(lookupPath);
    if (found.missingAt || !found.stat.isFile() || found.stat.nlink !== 1n || found.stat.size > BigInt(limit)) {
      refuse('vendor-ws-required-committed-file', { lookupPath });
    }
    const handle = await io(() => open(found.physical, constants.O_RDONLY | constants.O_NOFOLLOW), lookupPath);
    try {
      if (!sameStat(found.stat, await io(() => handle.stat({ bigint: true }), lookupPath))) {
        refuse('vendor-ws-candidate-changed', { lookupPath });
      }
      const hash = createHash('sha256'), chunk = Buffer.alloc(1024 * 1024);
      let byteLength = 0, header;
      while (true) {
        const { bytesRead } = await io(() => handle.read(chunk), lookupPath);
        if (!bytesRead) break;
        header ??= Buffer.from(chunk.subarray(0, Math.min(bytesRead, 64)));
        byteLength += bytesRead;
        if (byteLength > limit) refuse('vendor-ws-lookup-bound');
        hash.update(chunk.subarray(0, bytesRead));
      }
      const after = await io(() => lstat(found.physical, { bigint: true }), lookupPath);
      if (!sameStat(found.stat, after) || byteLength !== Number(after.size)) refuse('vendor-ws-candidate-changed', { lookupPath });
      const sha256 = hash.digest('hex');
      if (bytes && (byteLength !== bytes.length || sha256 !== digest(bytes))) refuse('vendor-ws-importer-bytes', { lookupPath });
      return { sha256, byteLength, header };
    } finally { await io(() => handle.close(), lookupPath); }
  };
  await readCommitted(`${wsController}/${sourcePath}`, 65536, sourceBytes);
  const metadata = await readCommitted(`${wsController}/node_modules/ws/package.json`, 65536);
  if (metadata.sha256 !== '584ce6e7516587ba249dc910b0c04e2753f6b3f451fc3a5bc324f7735bdacc71') {
    refuse('vendor-package-bytes-pin');
  }
  const node = await readCommitted(`${wsController}/runtime/bin/node`, 256 * 1024 * 1024);
  if (node.sha256 !== nodeSha256 || !node.header || node.header.length < 64 ||
      !node.header.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) || node.header[4] !== 2 ||
      node.header[5] !== 1 || ![2, 3].includes(node.header.readUInt16LE(16)) || node.header.readUInt16LE(18) !== 62) {
    refuse('vendor-ws-exact-node-elf-bytes', { measuredNodeSha256: node.sha256 });
  }
  const probes = [];
  for (const searchPath of searchPaths) for (const suffix of ['', ...wsExtensions]) {
    const path = `${searchPath}/${specifier}${suffix}`;
    const found = await locate(path);
    // Even an empty directory, special file or dangling link is unresolved,
    // never an opportunity to skip package exports/main/index resolution.
    if (!found.missingAt) refuse('vendor-ws-peer-name-present', { lookupPath: path });
    probes.push({ path, missingAt: found.missingAt });
  }
  for (const [path, directory] of directories) {
    const after = await io(() => lstat(path, { bigint: true }), directory.lookupPath);
    if (!sameStat(directory.stat, after)) refuse('vendor-ws-candidate-changed', { lookupPath: directory.lookupPath });
  }
  const directoryFacts = [...directories.values()].map(({ stat, names, lookupPath }) => ({ path: lookupPath,
    identity: ['dev', 'ino', 'mode', 'mtimeNs', 'ctimeNs'].map((key) => stat[key].toString()), names: [...names].sort() }))
    .sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return { kind: 'g004-pinned-ws-peer-candidate-absence-v1', importer: sourcePath,
    sourceSha256: context.pin.sourceSha256, offset, specifier,
    nodeVersion: '26.12.1', expectedNodeSha256: nodeSha256, measuredNodeSha256: node.sha256,
    environmentSha256: digest(JSON.stringify(Object.entries(environment).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))),
    searchPaths, extensions: [...wsExtensions], namespace: namespace.map((mount) => ({ ...mount })), probes,
    lookupWitnessSha256: digest(JSON.stringify(directoryFacts)), runtimeBindingVerified: false, executionApproval: false,
    externalInputsRequired: ['independently-approved-node-build-version-and-byte-binding',
      'actual-registry-peer-exact-environment-and-exec-argv',
      'unmodified-default-node-loaders-caches-extensions-no-hooks-vfs-package-map',
      'same-complete-namespace-permissions-and-immutability-at-runtime'] };
}
