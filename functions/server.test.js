"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const { createPairingHandlers } = require("./handlers");
const {
  createPairingHttpServer,
  loadServiceAccountFromEnv,
  resolveClientIpForServer,
} = require("./server");
const {
  COLLECTION_CHILD_SESSIONS,
  COLLECTION_DEVICES,
  COLLECTION_PAIRING_CODES,
  COLLECTION_PARENTS,
  DATABASE_ID,
  PROJECT_ID,
  deriveChildUid,
} = require("./validation");

function createFakeFieldValue() {
  const DELETE_SENTINEL = Symbol("DELETE");
  const TS_SENTINEL = Symbol("SERVER_TS");
  return {
    DELETE_SENTINEL,
    TS_SENTINEL,
    serverTimestamp: () => TS_SENTINEL,
    delete: () => DELETE_SENTINEL,
  };
}

function createInMemoryFirestore(FieldValue) {
  const collections = new Map();
  const getCol = (name) => {
    if (!collections.has(name)) collections.set(name, new Map());
    return collections.get(name);
  };
  const applyData = (existing, patch, merge) => {
    const base = merge && existing ? { ...existing } : {};
    for (const [k, v] of Object.entries(patch)) {
      if (v === FieldValue.DELETE_SENTINEL) {
        delete base[k];
      } else if (v === FieldValue.TS_SENTINEL) {
        base[k] = { seconds: 1700000000, nanoseconds: 0 };
      } else {
        base[k] = v;
      }
    }
    return base;
  };
  const makeRef = (colName, id) => ({
    colName,
    id,
    async get() {
      const data = getCol(colName).get(id);
      return {
        exists: data !== undefined,
        data: () => (data === undefined ? undefined : { ...data }),
      };
    },
  });
  return {
    _collections: collections,
    collection: (name) => ({ doc: (id) => makeRef(name, id) }),
    async runTransaction(fn) {
      const ops = [];
      const tx = {
        get: (ref) => ref.get(),
        set: (ref, data, opts) => ops.push(() => {
          const prev = getCol(ref.colName).get(ref.id);
          getCol(ref.colName).set(ref.id, applyData(prev, data, Boolean(opts && opts.merge)));
        }),
        update: (ref, patch) => ops.push(() => {
          const prev = getCol(ref.colName).get(ref.id);
          if (!prev) throw new Error(`Doc missing: ${ref.colName}/${ref.id}`);
          getCol(ref.colName).set(ref.id, applyData(prev, patch, true));
        }),
        delete: (ref) => ops.push(() => {
          getCol(ref.colName).delete(ref.id);
        }),
      };
      const result = await fn(tx);
      for (const op of ops) op();
      return result;
    },
  };
}

function httpRequest(port, { method = "GET", path = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : Buffer.from(body, "utf8");
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: {
          ...(payload ? { "Content-Length": payload.length } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Leave null for non-JSON responses
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("loadServiceAccountFromEnv validates JSON, required fields, and exact project ID", () => {
  assert.throws(() => loadServiceAccountFromEnv({}), /Missing Firebase Admin credentials/);
  assert.throws(
    () => loadServiceAccountFromEnv({ FIREBASE_SERVICE_ACCOUNT_JSON: "not-json" }),
    /not valid JSON/
  );
  assert.throws(
    () =>
      loadServiceAccountFromEnv({
        FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({
          project_id: "wrong-project",
          client_email: "svc@wrong-project.iam.gserviceaccount.com",
          private_key: "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
        }),
      }),
    /does not match expected project/
  );
  const loaded = loadServiceAccountFromEnv({
    FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({
      project_id: PROJECT_ID,
      client_email: `svc@${PROJECT_ID}.iam.gserviceaccount.com`,
      private_key: "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
    }),
  });
  assert.equal(loaded.project_id, PROJECT_ID);
});

test("resolveClientIpForServer uses trusted proxy hop count to prevent spoofed X-Forwarded-For", () => {
  const req = {
    headers: { "x-forwarded-for": "1.2.3.4, 198.51.100.77" },
    socket: { remoteAddress: "10.0.0.1" },
  };
  assert.equal(resolveClientIpForServer(req, { TRUST_PROXY_HOPS: "1" }), "198.51.100.77");
  assert.equal(resolveClientIpForServer(req, { TRUST_PROXY_HOPS: "2" }), "1.2.3.4");
  assert.equal(resolveClientIpForServer(req, { TRUST_PROXY_HOPS: "0" }), "10.0.0.1");
});

test("HTTP server handles health, pairing lifecycle, unlink, security headers, and strict errors end-to-end", async () => {
  const FieldValue = createFakeFieldValue();
  const db = createInMemoryFirestore(FieldValue);
  let lastCustomToken = null;
  let lastRevokedUid = null;
  const fixedNow = 1_700_000_000_000;
  const issuedTokens = new Map();

  // Seed parent and a valid 6-char pairing code
  db._collections.set(
    COLLECTION_PARENTS,
    new Map([["parent_A", { parentUid: "parent_A", displayName: "Mom" }]])
  );
  db._collections.set(
    COLLECTION_PAIRING_CODES,
    new Map([
      [
        "AB23CD",
        {
          parentUid: "parent_A",
          claimed: false,
          expiresAt: fixedNow + 10 * 60_000,
          createdAt: fixedNow - 1000,
          updatedAt: fixedNow - 1000,
        },
      ],
      [
        "EXP234",
        {
          parentUid: "parent_A",
          claimed: false,
          expiresAt: fixedNow - 1000,
          createdAt: fixedNow - 11 * 60_000,
          updatedAt: fixedNow - 11 * 60_000,
        },
      ],
    ])
  );

  const authClient = {
    async createCustomToken(uid, claims) {
      lastCustomToken = { uid, claims };
      const idToken = `id_${claims.linkSessionId}`;
      issuedTokens.set(idToken, { uid, ...claims });
      return `custom_${claims.linkSessionId}`;
    },
    async verifyIdToken(token, checkRevoked) {
      assert.equal(checkRevoked, true);
      const data = issuedTokens.get(token);
      if (!data) {
        const err = new Error("Revoked or invalid");
        err.code = "auth/id-token-revoked";
        throw err;
      }
      return data;
    },
    async revokeRefreshTokens(uid) {
      lastRevokedUid = uid;
      for (const [k, v] of issuedTokens.entries()) {
        if (v.uid === uid) issuedTokens.delete(k);
      }
    },
  };

  let requestedDbId = null;
  const handlers = createPairingHandlers({
    getDb: (dbId) => {
      requestedDbId = dbId;
      return db;
    },
    getAuthClient: () => authClient,
    FieldValue,
    logger: { warn() {}, error() {} },
    now: () => fixedNow,
  });

  const server = createPairingHttpServer({ handlers, env: { TRUST_PROXY_HOPS: "1" } });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    // 1. /health returns 200 with exact database ID and no secrets
    const health = await httpRequest(port, { path: "/health" });
    assert.equal(health.status, 200);
    assert.equal(health.json.status, "ok");
    assert.equal(health.json.databaseId, DATABASE_ID);
    assert.equal(health.headers["x-content-type-options"], "nosniff");
    assert.equal(health.headers["cache-control"], "no-store");
    assert.equal(health.headers["access-control-allow-origin"], undefined);

    // 2. Unknown route, wrong method, wrong content-type, malformed JSON, oversized body
    assert.equal((await httpRequest(port, { path: "/unknown" })).status, 404);
    assert.equal((await httpRequest(port, { path: "/claimPairingCode", method: "GET" })).status, 405);
    assert.equal(
      (
        await httpRequest(port, {
          path: "/claimPairingCode",
          method: "POST",
          headers: { "Content-Type": "text/plain" },
          body: "hello",
        })
      ).status,
      415
    );
    assert.equal(
      (
        await httpRequest(port, {
          path: "/claimPairingCode",
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{bad",
        })
      ).status,
      400
    );
    assert.equal(
      (
        await httpRequest(port, {
          path: "/claimPairingCode",
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code: "AB23CD", deviceId: "dev-12345678", pad: "x".repeat(9000) }),
        })
      ).status,
      413
    );

    // 3. Expired pairing code -> 410 EXPIRED
    const expiredRes = await httpRequest(port, {
      path: "/claimPairingCode",
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: "EXP234", deviceId: "550e8400-e29b-41d4-a716-446655440000" }),
    });
    assert.equal(expiredRes.status, 410);
    assert.equal(expiredRes.json.code, "EXPIRED");

    // 4. Valid pairing code -> 200, writes device doc + child session + updatedAt on pairing code
    const deviceId = "550e8400-e29b-41d4-a716-446655440000";
    const claimRes = await httpRequest(port, {
      path: "/claimPairingCode",
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code: "ab23cd",
        deviceId,
        deviceName: "Kid Phone",
        manufacturer: "Samsung",
        model: "Galaxy A55",
        androidVersion: "15",
        batteryPercent: 78,
        charging: true,
        online: true,
        connectivityType: "WIFI",
      }),
    });
    assert.equal(claimRes.status, 200);
    assert.equal(requestedDbId, DATABASE_ID);
    assert.equal(claimRes.json.parentUid, "parent_A");
    assert.equal(claimRes.json.parentDisplayName, "Mom");
    assert.equal(claimRes.json.deviceId, deviceId);
    assert.equal(lastCustomToken.uid, deriveChildUid(deviceId));
    assert.equal(lastCustomToken.claims.role, "child");
    assert.equal(lastCustomToken.claims.deviceId, deviceId);
    assert.equal(lastCustomToken.claims.parentUid, "parent_A");
    assert.match(lastCustomToken.claims.linkSessionId, /^[a-f0-9]{32}$/);

    const savedDevice = db._collections.get(COLLECTION_DEVICES).get(deviceId);
    assert.equal(savedDevice.parentUid, "parent_A");
    assert.equal(savedDevice.batteryPercent, 78);
    assert.equal(savedDevice.charging, true);
    assert.equal(savedDevice.status, "ONLINE");
    const savedCode = db._collections.get(COLLECTION_PAIRING_CODES).get("AB23CD");
    assert.equal(savedCode.claimed, true);
    assert.equal(savedCode.claimedByUid, deriveChildUid(deviceId));
    assert.equal(savedCode.claimedDeviceId, deviceId);
    assert.ok(savedCode.updatedAt);

    // 5. Reusing claimed pairing code -> 409 ALREADY_CLAIMED
    const reuseRes = await httpRequest(port, {
      path: "/claimPairingCode",
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: "AB23CD", deviceId: "660e8400-e29b-41d4-a716-446655440000" }),
    });
    assert.equal(reuseRes.status, 409);
    assert.equal(reuseRes.json.code, "ALREADY_CLAIMED");

    // 6. Unlink without token -> 401; with valid token -> 200 and revokes token + deletes docs
    const unauthUnlink = await httpRequest(port, {
      path: "/unlinkDevice",
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ deviceId }),
    });
    assert.equal(unauthUnlink.status, 401);

    const idToken = `id_${lastCustomToken.claims.linkSessionId}`;
    const unlinkRes = await httpRequest(port, {
      path: "/unlinkDevice",
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ deviceId }),
    });
    assert.equal(unlinkRes.status, 200);
    assert.equal(unlinkRes.json.unlinked, true);
    assert.equal(lastRevokedUid, deriveChildUid(deviceId));
    assert.equal(db._collections.get(COLLECTION_DEVICES).has(deviceId), false);
    assert.equal(db._collections.get(COLLECTION_CHILD_SESSIONS).has(deviceId), false);

    // 7. Reusing revoked token -> 401 UNAUTHENTICATED
    const revokedRes = await httpRequest(port, {
      path: "/unlinkDevice",
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ deviceId }),
    });
    assert.equal(revokedRes.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
