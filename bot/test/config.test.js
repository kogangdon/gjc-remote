import assert from "node:assert/strict";
import test from "node:test";
import {
  createManagedAuthoritySelection,
  loadChannelMapState,
  loadManagedChannelMapState,
  projectManagedRoutes,
  parseAllowedUsers,
  readLegacyV0SourceSnapshot,
  verifyLegacyV0SourceFence,
  parseHostTokensForAuthority,
  validateChannelHosts,
} from "../src/config.js";
import { parseChannelMap, parseHostTokens } from "@gjc-remote/shared/bot-configuration.js";
import { fingerprintManagedMappingRecord, fingerprintManagedRouteRecord } from "../../shared/mapping-envelope.js";
import { canonicalJsonHash } from "../../shared/strict-json.js";

test("parseChannelMap normalizes POSIX and Windows routes and omits _comment", () => {
  const raw = {
    _comment: "example routes",
    "123": { hostId: " posix-host ", workDir: " /srv/project " },
    "456": { hostId: " windows-host ", workDir: String.raw` C:\work\project ` },
    "789": { hostId: "unc-host", workDir: String.raw` \\server\share\project ` },
  };

  assert.deepEqual(parseChannelMap(raw), {
    "123": { hostId: "posix-host", workDir: "/srv/project" },
    "456": { hostId: "windows-host", workDir: String.raw`C:\work\project` },
    "789": { hostId: "unc-host", workDir: String.raw`\\server\share\project` },
  });
});

test("projectManagedRoutes preserves authenticated workspace identity without paths", () => {
  const mapping = fingerprintManagedMappingRecord({
    mappingId: "mapping-1",
    hostId: "host",
    fenceGeneration: 1,
    mappingGeneration: 4,
    workspaceGeneration: 7,
    mappingVersion: 1,
    sourcePlatform: "posix",
    workspaceId: "workspace-1",
    workDir: null,
    sourceRoot: "/srv/repo",
    containerRoot: "/workspace",
    volumeIdentity: "volume-1",
    casePolicy: "sensitive",
    immutableDefault: false,
    mappingFingerprint: null,
  });
  const route = fingerprintManagedRouteRecord({
    channelId: "123",
    hostId: mapping.hostId,
    mappingId: mapping.mappingId,
    fenceGeneration: mapping.fenceGeneration,
    mappingGeneration: mapping.mappingGeneration,
    workspaceGeneration: mapping.workspaceGeneration,
    mappingVersion: mapping.mappingVersion,
    sourcePlatform: mapping.sourcePlatform,
    workspaceId: mapping.workspaceId,
    workDir: mapping.workDir,
    routeFingerprint: null,
  }, mapping);
  const target = {
    version: 2,
    managementStamp: "gjc-management-channels/v2",
    revision: 1,
    authorityEpoch: 1,
    fenceGeneration: 1,
    mappingGeneration: 4,
    tokenConfigGeneration: 1,
    tokenConfigHostSetFingerprint: "a".repeat(64),
    targetState: "managed",
    dispatchClass: "workspace-only",
    mappings: { [mapping.mappingId]: mapping },
    routes: { "123": route },
    configFingerprint: null,
  };
  const { configFingerprint: _ignored, ...withoutFingerprint } = target;
  target.configFingerprint = canonicalJsonHash(withoutFingerprint);
  const projected = projectManagedRoutes(target);
  assert.deepEqual(projected["123"], {
    hostId: "host",
    workDir: null,
    mappingId: "mapping-1",
    mappingGeneration: 4,
    workspaceGeneration: 7,
    mappingVersion: 1,
    sourcePlatform: "posix",
    workspaceId: "workspace-1",
    routeFingerprint: route.routeFingerprint,
    authority: {
      authorityEpoch: 1,
      fenceGeneration: 1,
      hostId: "host",
      mappingId: "mapping-1",
      mappingGeneration: 4,
      workspaceGeneration: 7,
      mappingVersion: 1,
      sourcePlatform: "posix",
      workspaceId: "workspace-1",
      authorityFingerprint: mapping.mappingFingerprint,
    },
    mapping: { ...mapping },
  });
  assert.equal(Object.isFrozen(projected["123"]), true);
  assert.equal(Object.isFrozen(projected["123"].authority), true);
  assert.equal(Object.isFrozen(projected["123"].mapping), true);
  assert.equal(projected["123"].authority.authorityFingerprint, mapping.mappingFingerprint);
  assert.notEqual(projected["123"].routeFingerprint, projected["123"].authority.authorityFingerprint);
  assert.deepEqual(projected["123"].mapping, mapping);
  assert.equal(
    projected["123"].authority.authorityFingerprint,
    projected["123"].mapping.mappingFingerprint
  );

  const legacyMapping = fingerprintManagedMappingRecord({
    ...mapping,
    workspaceId: null,
    workDir: "/srv/repo",
    mappingFingerprint: null,
  });
  const legacyRoute = fingerprintManagedRouteRecord({
    ...route,
    workspaceId: null,
    workDir: "/srv/repo",
    routeFingerprint: null,
  }, legacyMapping);
  const legacyTarget = {
    ...target,
    mappings: { [legacyMapping.mappingId]: legacyMapping },
    routes: { "123": legacyRoute },
    configFingerprint: null,
  };
  const { configFingerprint: _legacyIgnored, ...legacyWithoutFingerprint } = legacyTarget;
  legacyTarget.configFingerprint = canonicalJsonHash(legacyWithoutFingerprint);
  assert.throws(
    () => projectManagedRoutes(legacyTarget),
    { name: "TypeError", message: "MANAGED_ROUTE_PATH_FORBIDDEN" }
  );
});

test("parseChannelMap returns fresh objects without mutating its input", () => {
  const route = { hostId: " host ", workDir: " /workspace " };
  const raw = { "123": route };

  const parsed = parseChannelMap(raw);

  assert.notEqual(parsed, raw);
  assert.notEqual(parsed["123"], route);
  assert.deepEqual(raw, { "123": { hostId: " host ", workDir: " /workspace " } });
  parsed["123"].hostId = "changed";
  assert.equal(route.hostId, " host ");
});

test("parseChannelMap rejects malformed top-level values", () => {
  for (const raw of [null, [], "routes"]) {
    assert.throws(() => parseChannelMap(raw), {
      name: "TypeError",
      message: /CHANNEL_MAP.*plain object/,
    });
  }
  assert.throws(() => parseChannelMap({ _comment: 123 }), {
    name: "TypeError",
    message: /CHANNEL_MAP.*_comment.*string/,
  });
});

test("parseChannelMap rejects malformed routes", () => {
  for (const route of [null, [], "route"]) {
    assert.throws(() => parseChannelMap({ "123": route }), {
      name: "TypeError",
      message: /CHANNEL_MAP route "123".*plain object/,
    });
  }
});

test("parseChannelMap requires exactly the route fields", () => {
  assert.throws(
    () => parseChannelMap({ "123": { hostId: "host" } }),
    /CHANNEL_MAP route "123".*exactly hostId and workDir/
  );
  assert.throws(
    () =>
      parseChannelMap({
        "123": { hostId: "host", workDir: "/work", extra: true },
      }),
    /CHANNEL_MAP route "123".*exactly hostId and workDir/
  );
});

test("parseChannelMap rejects empty route values and relative workDir", () => {
  assert.throws(
    () => parseChannelMap({ "123": { hostId: "  ", workDir: "/work" } }),
    /CHANNEL_MAP route "123" hostId.*empty/
  );
  assert.throws(
    () => parseChannelMap({ "123": { hostId: "host", workDir: "  " } }),
    /CHANNEL_MAP route "123" workDir.*empty/
  );
  assert.throws(
    () => parseChannelMap({ "123": { hostId: "host", workDir: "relative/path" } }),
    /CHANNEL_MAP route "123" workDir.*fully qualified/
  );
  for (const workDir of [String.raw`\project`, String.raw`\\server`]) {
    assert.throws(
      () => parseChannelMap({ "123": { hostId: "host", workDir } }),
      /CHANNEL_MAP route "123" workDir.*fully qualified/
    );
  }
});

test("parseChannelMap rejects non-decimal channel keys", () => {
  assert.throws(
    () => parseChannelMap({ "channel-123": { hostId: "host", workDir: "/work" } }),
    /CHANNEL_MAP route key "channel-123".*decimal Discord ID/
  );
});

test("parseHostTokens returns an empty Map for empty input", () => {
  assert.deepEqual(parseHostTokens(""), new Map());
  assert.deepEqual(parseHostTokens("  \t\n  "), new Map());
});

test("parseHostTokens trims entries and preserves colons in tokens", () => {
  assert.deepEqual(
    parseHostTokens(" host-one : token:with:colons , host-two: second-token "),
    new Map([
      ["host-one", "token:with:colons"],
      ["host-two", "second-token"],
    ])
  );
});

test("parseHostTokens rejects malformed entries without exposing their contents", () => {
  const secret = "malformed-secret";

  assert.throws(() => parseHostTokens(secret), (error) => {
    assert.match(error.message, /HOST_TOKENS entry 1.*malformed/);
    assert.doesNotMatch(error.message, new RegExp(secret));
    return true;
  });
});

test("parseHostTokens rejects empty fields without exposing token values", () => {
  const secret = "secret-token-value";

  assert.throws(() => parseHostTokens(`:${secret}`), (error) => {
    assert.match(error.message, /HOST_TOKENS entry 1.*empty host ID/);
    assert.doesNotMatch(error.message, new RegExp(secret));
    return true;
  });
  assert.throws(() => parseHostTokens("host:"), /HOST_TOKENS entry 1.*empty token/);
});

test("parseHostTokens rejects duplicate hosts without exposing token values", () => {
  const firstSecret = "first-secret";
  const secondSecret = "second-secret";

  assert.throws(() => parseHostTokens(`host:${firstSecret},host:${secondSecret}`), (error) => {
    assert.match(error.message, /HOST_TOKENS entry 2.*duplicate host ID/);
    assert.doesNotMatch(error.message, new RegExp(`${firstSecret}|${secondSecret}`));
    return true;
  });
});

test("managed authority selects strict LF hostId=token grammar without legacy fallback", () => {
  assert.deepEqual(
    parseHostTokensForAuthority("host-one=token:one\nhost-two=token,two\n", true),
    new Map([["host-one", "token:one"], ["host-two", "token,two"]]),
  );
  assert.throws(
    () => parseHostTokensForAuthority(" host-one : token ", true),
    /hostId=token/,
  );
  assert.deepEqual(
    parseHostTokensForAuthority(" host-one : token ", false),
    new Map([["host-one", "token"]]),
  );
});

test("parseAllowedUsers returns an empty array for empty input", () => {
  assert.deepEqual(parseAllowedUsers(""), []);
  assert.deepEqual(parseAllowedUsers("  \t\n  "), []);
});

test("parseAllowedUsers trims and deduplicates in first-occurrence order", () => {
  assert.deepEqual(parseAllowedUsers(" 123,456,123, 789 ,456 "), [
    "123",
    "456",
    "789",
  ]);
});

test("parseAllowedUsers rejects invalid and empty entries", () => {
  assert.throws(
    () => parseAllowedUsers("123,user-456"),
    /ALLOWED_USERS entry 2.*decimal Discord ID/
  );
  assert.throws(
    () => parseAllowedUsers("123,,456"),
    /ALLOWED_USERS entry 2.*empty/
  );
});

test("validateChannelHosts rejects unmapped credentials and allows unused tokens", () => {
  const channelMap = {
    "123": { hostId: "known", workDir: "/work" },
  };
  const tokens = new Map([
    ["known", "token"],
    ["unused", "other-token"],
  ]);

  assert.doesNotThrow(() => validateChannelHosts(channelMap, tokens));
  assert.throws(
    () => validateChannelHosts(channelMap, new Map([["other", "token"]])),
    /route "123".*unknown hostId "known"/
  );
});

test("loadChannelMapState swaps only fully valid replacements", () => {
  const current = {
    "123": { hostId: "known", workDir: "/old" },
  };
  const valid = loadChannelMapState({
    current,
    readText: () => JSON.stringify({ "456": { hostId: "known", workDir: "/new" } }),
    validate: (next) => validateChannelHosts(next, new Map([["known", "token"]])),
  });

  assert.equal(valid.ok, true);
  assert.deepEqual(valid.map, {
    "456": { hostId: "known", workDir: "/new" },
  });
  assert.notEqual(valid.map, current);

  for (const readText of [
    () => "{",
    () => JSON.stringify({ "456": { hostId: "missing", workDir: "/new" } }),
  ]) {
    const invalid = loadChannelMapState({
      current: valid.map,
      readText,
      validate: (next) => validateChannelHosts(next, new Map([["known", "token"]])),
    });

    assert.equal(invalid.ok, false);
    assert.equal(invalid.map, valid.map);
    assert.ok(invalid.error instanceof Error);
  }
});

test("loadChannelMapState reports startup failure without inventing a map", () => {
  const result = loadChannelMapState({
    current: undefined,
    readText: () => "[]",
  });

  assert.equal(result.ok, false);
  assert.equal(result.map, undefined);
  assert.match(result.error.message, /CHANNEL_MAP.*plain object/);
});
test("durable managed history prevents legacy-v0 fallback after complete sidecar loss", async () => {
  const selection = createManagedAuthoritySelection();
  const current = { "1": { hostId: "host", workDir: "/workspace" } };
  const result = await loadManagedChannelMapState({
    current,
    authoritySelection: selection,
    readSnapshot: async () => ({
      controlRootAbsent: true,
      managedHistoryMarkerPresent: true,
      targetBytes: Buffer.from(JSON.stringify({ "2": { hostId: "host", workDir: "/legacy" } })),
    }),
  });

  assert.equal(result.ok, false);
  assert.equal(result.classification.routeDisposition, "no-route");

  const restarted = await loadManagedChannelMapState({
    current,
    authoritySelection: createManagedAuthoritySelection(),
    readSnapshot: async () => ({
      controlRootAbsent: true,
      managedHistoryMarkerPresent: true,
      targetBytes: Buffer.from(JSON.stringify({ "2": { hostId: "host", workDir: "/legacy" } })),
    }),
  });

  assert.equal(restarted.ok, false);
  assert.equal(restarted.classification.sourceKind, "unavailable");
  assert.equal(restarted.classification.routeDisposition, "no-route");
});
test("managed-history sidecar presence and inspection failure fail closed before legacy parsing", () => {
  const targetPath = "/state/channels.json";
  const markerPath = "/state/.channels.json.managed-history.json";
  const targetStat = { dev: 1, ino: 2, size: 2, mtimeMs: 3, ctimeMs: 4, isFile: () => true, isSymbolicLink: () => false };
  const markerStat = { dev: 1, ino: 3, size: 2, mtimeMs: 3, ctimeMs: 4 };
  const absent = (path) => {
    const error = new Error("absent");
    error.code = "ENOENT";
    throw error;
  };
  const present = readLegacyV0SourceSnapshot({
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    managedHistoryMarkerPath: markerPath,
    fs: {
      lstatSync: (path) => path === targetPath ? targetStat : path === markerPath ? markerStat : absent(path),
      readFileSync: () => { throw new Error("legacy target must not be read"); },
    },
  });
  assert.equal(present.legacyV0Verified, false);
  assert.equal(present.managedHistoryMarkerPresent, true);

  assert.throws(() => readLegacyV0SourceSnapshot({
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    managedHistoryMarkerPath: markerPath,
    fs: {
      lstatSync: (path) => {
        if (path === markerPath) {
          const error = new Error("access denied");
          error.code = "EACCES";
          throw error;
        }
        return path === targetPath ? targetStat : absent(path);
      },
      readFileSync: () => Buffer.from("{}"),
    },
  }), /access denied/);
});

test("managed-history creation during legacy load cannot be accepted as legacy-v0", () => {
  const targetPath = "/state/channels.json";
  const markerPath = "/state/.channels.json.managed-history.json";
  const targetStat = { dev: 1, ino: 2, size: 2, mtimeMs: 3, ctimeMs: 4, isFile: () => true, isSymbolicLink: () => false };
  const markerStat = { dev: 1, ino: 3, size: 2, mtimeMs: 3, ctimeMs: 4 };
  let reads = 0;
  const absent = () => {
    const error = new Error("absent");
    error.code = "ENOENT";
    throw error;
  };
  assert.throws(() => readLegacyV0SourceSnapshot({
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    managedHistoryMarkerPath: markerPath,
    fs: {
      lstatSync: (path) => {
        if (path === targetPath) return targetStat;
        if (path === markerPath && reads > 0) return markerStat;
        return absent();
      },
      readFileSync: () => {
        reads += 1;
        return Buffer.from("{}");
      },
    },
  }), /changed while loading/);
});
test("bootstrap blocker present before a legacy read fails closed", () => {
  const targetPath = "/state/channels.json";
  const blockerPath = "/state/.channels.json.genesis-bootstrap-blocker";
  const blockerStat = { dev: 1, ino: 3, size: 2, mtimeMs: 3, ctimeMs: 4 };
  const absent = () => {
    const error = new Error("absent");
    error.code = "ENOENT";
    throw error;
  };
  let targetRead = false;

  const snapshot = readLegacyV0SourceSnapshot({
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    bootstrapBlockerPath: blockerPath,
    fs: {
      lstatSync: (path) => path === blockerPath ? blockerStat : absent(),
      readFileSync: () => {
        targetRead = true;
        return Buffer.from("{}");
      },
    },
  });

  assert.equal(snapshot.legacyV0Verified, false);
  assert.equal(snapshot.bootstrapBlockerPresent, true);
  assert.equal(targetRead, false);
});

test("bootstrap blocker appearance during a legacy read fails closed", () => {
  const targetPath = "/state/channels.json";
  const blockerPath = "/state/.channels.json.genesis-bootstrap-blocker";
  const targetStat = { dev: 1, ino: 2, size: 2, mtimeMs: 3, ctimeMs: 4, isFile: () => true, isSymbolicLink: () => false };
  const blockerStat = { dev: 1, ino: 3, size: 2, mtimeMs: 3, ctimeMs: 4 };
  let blockerPresent = false;
  const absent = () => {
    const error = new Error("absent");
    error.code = "ENOENT";
    throw error;
  };

  assert.throws(() => readLegacyV0SourceSnapshot({
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    bootstrapBlockerPath: blockerPath,
    fs: {
      lstatSync: (path) => {
        if (path === blockerPath) return blockerPresent ? blockerStat : absent();
        if (path === targetPath) return targetStat;
        return absent();
      },
      readFileSync: () => {
        blockerPresent = true;
        return Buffer.from("{}");
      },
    },
  }), /changed while loading/);
});

test("bootstrap blocker appearance after a legacy read invalidates its fence", () => {
  const targetPath = "/state/channels.json";
  const blockerPath = "/state/.channels.json.genesis-bootstrap-blocker";
  const targetStat = { dev: 1, ino: 2, size: 2, mtimeMs: 3, ctimeMs: 4, isFile: () => true, isSymbolicLink: () => false };
  const blockerStat = { dev: 1, ino: 3, size: 2, mtimeMs: 3, ctimeMs: 4 };
  let blockerPresent = false;
  const absent = () => {
    const error = new Error("absent");
    error.code = "ENOENT";
    throw error;
  };
  const fs = {
    lstatSync: (path) => {
      if (path === blockerPath) return blockerPresent ? blockerStat : absent();
      if (path === targetPath) return targetStat;
      return absent();
    },
    readFileSync: () => Buffer.from("{}"),
  };
  const options = {
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    bootstrapBlockerPath: blockerPath,
    fs,
  };
  const snapshot = readLegacyV0SourceSnapshot(options);
  blockerPresent = true;

  assert.equal(verifyLegacyV0SourceFence(options, snapshot.legacyFence), false);
});

test("bootstrap blocker inspection errors fail closed", () => {
  const targetPath = "/state/channels.json";
  const blockerPath = "/state/.channels.json.genesis-bootstrap-blocker";
  const denied = () => {
    const error = new Error("access denied");
    error.code = "EACCES";
    throw error;
  };

  assert.throws(() => readLegacyV0SourceSnapshot({
    targetPath,
    controlDirectoryPath: "/state/.gjc-remote-control",
    controlRootPath: "/state/.gjc-remote-control/control-root.json",
    bootstrapBlockerPath: blockerPath,
    fs: {
      lstatSync: (path) => path === blockerPath ? denied() : denied(),
      readFileSync: () => Buffer.from("{}"),
    },
  }), /access denied/);
});

test("managed selection remains latched after its marker is deleted", async () => {
  const selection = createManagedAuthoritySelection();
  const current = { "1": { hostId: "host", workDir: "/workspace" } };
  const managed = await loadManagedChannelMapState({
    current,
    authoritySelection: selection,
    readSnapshot: async () => ({
      controlRootAbsent: true,
      managedHistoryMarkerPresent: true,
      targetBytes: Buffer.from("{}"),
    }),
  });
  assert.equal(managed.ok, false);

  const afterDeletion = await loadManagedChannelMapState({
    current,
    authoritySelection: selection,
    readSnapshot: async () => ({
      controlRootAbsent: true,
      legacyV0Verified: true,
      legacyFence: { generation: "legacy" },
      targetBytes: Buffer.from(JSON.stringify({ "2": { hostId: "host", workDir: "/legacy" } })),
    }),
  });
  assert.equal(afterDeletion.ok, false);
  assert.equal(afterDeletion.classification.routeDisposition, "no-route");
});
