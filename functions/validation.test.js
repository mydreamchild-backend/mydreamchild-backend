"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  COLLECTION_CHILD_SESSIONS,
  DATABASE_ID,
  PAIRING_EXPIRY_MS,
  PROJECT_ID,
  buildInitialDeviceDocument,
  checkPairingCodeRecord,
  constantTimeEquals,
  decideUnlinkAction,
  deriveChildUid,
  evaluateRateLimit,
  extractClientIp,
  generateLinkSessionId,
  hashRateLimitKey,
  readSchemaConfig,
  validateBearerToken,
  validateChildTokenClaims,
  validateClaimBody,
  validateUnlinkBody,
} = require("./validation");

test("validateClaimBody accepts valid payload and normalizes uppercase code", () => {
  const result = validateClaimBody({
    code: "ab23cd",
    deviceId: "550e8400-e29b-41d4-a716-446655440000",
    deviceName: "  Maya's Phone ",
    manufacturer: "Samsung",
    model: "Galaxy A55",
    androidVersion: "15",
    apiLevel: 35,
    batteryPercent: 84,
    charging: true,
    online: true,
    connectivityType: "wifi",
  });
  assert.equal(result.ok, true);
  assert.equal(result.value.code, "AB23CD");
  assert.equal(result.value.deviceName, "Maya's Phone");
  assert.equal(result.value.batteryPercent, 84);
  assert.equal(result.value.charging, true);
  assert.equal(result.value.connectivityType, "WIFI");
});

test("validateClaimBody rejects invalid codes, ambiguous chars, path traversal, and bad types", () => {
  assert.equal(validateClaimBody(null).ok, false);
  assert.equal(validateClaimBody([]).ok, false);
  assert.equal(validateClaimBody({ code: "AB23", deviceId: "12345678" }).code, "INVALID_CODE");
  assert.equal(validateClaimBody({ code: "../abc", deviceId: "12345678" }).code, "INVALID_CODE");
  for (const ambiguous of ["AB01IO", "ABCD02", "ABCD12", "ABCDI2", "ABCDO2"]) {
    assert.equal(
      validateClaimBody({ code: ambiguous, deviceId: "12345678" }).code,
      "INVALID_CODE",
      `Expected ${ambiguous} to be rejected`
    );
  }
  assert.equal(validateClaimBody({ code: "AB23CD", deviceId: "../etc/passwd" }).ok, false);
  assert.equal(validateClaimBody({ code: "AB23CD", deviceId: "short" }).ok, false);
  assert.equal(
    validateClaimBody({ code: "AB23CD", deviceId: "12345678", batteryPercent: 101 }).ok,
    false
  );
  assert.equal(
    validateClaimBody({ code: "AB23CD", deviceId: "12345678", charging: "yes" }).ok,
    false
  );
  assert.equal(
    validateClaimBody({ code: "AB23CD", deviceId: "12345678", connectivityType: "BLUETOOTH" }).ok,
    false
  );
  const capped = validateClaimBody({
    code: "AB23CD",
    deviceId: "12345678",
    manufacturer: "M".repeat(90),
    model: "X".repeat(90),
  });
  assert.equal(capped.ok, true);
  assert.equal(capped.value.manufacturer.length, 60);
  assert.equal(capped.value.model.length, 60);
});

test("checkPairingCodeRecord enforces claimed, 10-minute expiry, and parentUid", () => {
  const config = readSchemaConfig({});
  const now = 1_700_000_000_000;

  assert.equal(checkPairingCodeRecord(null, now, config).code, "INVALID_CODE");
  assert.equal(
    checkPairingCodeRecord({ claimed: true, parentUid: "p1", expiresAt: now + 60_000 }, now, config)
      .code,
    "ALREADY_CLAIMED"
  );
  assert.equal(
    checkPairingCodeRecord({ claimed: false, parentUid: "p1", expiresAt: now - 1 }, now, config)
      .code,
    "EXPIRED"
  );
  assert.equal(
    checkPairingCodeRecord(
      { claimed: false, parentUid: "p1", expiresAt: { toMillis: () => now - 100 } },
      now,
      config
    ).code,
    "EXPIRED"
  );
  assert.equal(checkPairingCodeRecord({ claimed: false, parentUid: "p1" }, now, config).code, "EXPIRED");

  const viaCreatedAt = checkPairingCodeRecord(
    { claimed: false, parentUid: "p1", createdAt: now - (PAIRING_EXPIRY_MS - 1000) },
    now,
    config
  );
  assert.equal(viaCreatedAt.ok, true);
  assert.equal(viaCreatedAt.parentUid, "p1");

  const expiredViaCreatedAt = checkPairingCodeRecord(
    { claimed: false, parentUid: "p1", createdAt: now - (PAIRING_EXPIRY_MS + 1000) },
    now,
    config
  );
  assert.equal(expiredViaCreatedAt.code, "EXPIRED");

  assert.equal(
    checkPairingCodeRecord(
      { claimed: false, claimedByUid: "child_abc", parentUid: "p1", expiresAt: now + 60_000 },
      now,
      config
    ).code,
    "ALREADY_CLAIMED"
  );
  assert.equal(
    checkPairingCodeRecord(
      { claimed: false, parentUid: "p1", expiresAt: Math.floor((now - 5_000) / 1000) },
      now,
      config
    ).code,
    "EXPIRED"
  );
  assert.equal(
    checkPairingCodeRecord(
      { claimed: false, parentUid: "p1", expiresAt: new Date(now + 60_000).toISOString() },
      now,
      config
    ).ok,
    true
  );

  const missingParent = checkPairingCodeRecord(
    { claimed: false, expiresAt: now + 60_000 },
    now,
    config
  );
  assert.equal(missingParent.code, "INVALID_CODE");
});

test("buildInitialDeviceDocument uses exact Parent App 20-field schema with charging (not isCharging)", () => {
  const config = readSchemaConfig({});
  assert.equal(config.databaseId, DATABASE_ID);
  const sentinel = { __ts: true };
  const input = validateClaimBody({
    code: "G2AD77",
    deviceId: "550e8400-e29b-41d4-a716-446655440000",
    manufacturer: "Google",
    model: "Pixel 9",
    androidVersion: "15",
    batteryPercent: 62,
    charging: false,
    online: true,
    connectivityType: "CELLULAR",
  }).value;

  const doc = buildInitialDeviceDocument({
    parentUid: "parent_123",
    pairingChildLabel: "Kid Phone",
    input,
    existingDevice: null,
    nowMillis: 0,
    serverTimestamp: sentinel,
    config,
  });

  const expectedKeys = [
    "parentUid",
    "name",
    "childLabel",
    "status",
    "batteryPercent",
    "charging",
    "networkLabel",
    "protectionLabel",
    "manufacturer",
    "model",
    "androidVersion",
    "wifiStatus",
    "mobileNetwork",
    "internetStatus",
    "lastSeenLabel",
    "automaticTrackingEnabled",
    "trackingIntervalMinutes",
    "unreadAlertCount",
    "createdAt",
    "updatedAt",
  ].sort();

  assert.deepEqual(Object.keys(doc).sort(), expectedKeys);
  assert.equal("isCharging" in doc, false);
  assert.equal(doc.status, "ONLINE");
  assert.equal(doc.charging, false);
  assert.equal(doc.batteryPercent, 62);
  assert.equal(doc.networkLabel, "Mobile Data");
  assert.equal(doc.wifiStatus, "Disconnected");
  assert.equal(doc.mobileNetwork, "Connected");
  assert.equal(doc.internetStatus, "Online");
  assert.equal(doc.childLabel, "Kid Phone");
  assert.equal(doc.lastSeenLabel, "1970-01-01T00:00:00Z");
  assert.equal(doc.createdAt, sentinel);
  assert.equal(doc.updatedAt, sentinel);

  // Preserves parent-owned fields when same parent re-pairs
  const existing = {
    parentUid: "parent_123",
    name: "Custom Name",
    automaticTrackingEnabled: false,
    trackingIntervalMinutes: 30,
    unreadAlertCount: 4,
    createdAt: "ORIGINAL_TS",
  };
  const relinkSame = buildInitialDeviceDocument({
    parentUid: "parent_123",
    pairingChildLabel: null,
    input,
    existingDevice: existing,
    nowMillis: 1000,
    serverTimestamp: sentinel,
    config,
  });
  assert.equal(relinkSame.name, "Custom Name");
  assert.equal(relinkSame.automaticTrackingEnabled, false);
  assert.equal(relinkSame.trackingIntervalMinutes, 30);
  assert.equal(relinkSame.unreadAlertCount, 4);
  assert.equal(relinkSame.createdAt, "ORIGINAL_TS");

  // Resets parent-owned fields when a different parent links the device
  const relinkOther = buildInitialDeviceDocument({
    parentUid: "parent_999",
    pairingChildLabel: null,
    input,
    existingDevice: existing,
    nowMillis: 1000,
    serverTimestamp: sentinel,
    config,
  });
  assert.equal(relinkOther.name, "Google Pixel 9");
  assert.equal(relinkOther.automaticTrackingEnabled, true);
  assert.equal(relinkOther.trackingIntervalMinutes, 15);
  assert.equal(relinkOther.unreadAlertCount, 0);
  assert.equal(relinkOther.createdAt, sentinel);

  // Null batteryPercent defaults to 0 so the required field is never omitted
  const noBatteryInput = validateClaimBody({
    code: "G2AD77",
    deviceId: "550e8400-e29b-41d4-a716-446655440000",
    manufacturer: "M".repeat(90),
    model: "X".repeat(90),
    androidVersion: "1".repeat(60),
    batteryPercent: null,
  }).value;
  const noBatteryDoc = buildInitialDeviceDocument({
    parentUid: "parent_123",
    pairingChildLabel: null,
    input: noBatteryInput,
    existingDevice: null,
    nowMillis: 0,
    serverTimestamp: sentinel,
    config,
  });
  assert.equal("batteryPercent" in noBatteryDoc, true);
  assert.equal(noBatteryDoc.batteryPercent, 0);
  assert.equal(noBatteryDoc.manufacturer.length, 60);
  assert.equal(noBatteryDoc.model.length, 60);
  assert.equal(noBatteryDoc.androidVersion.length, 40);
  assert.equal(config.pairingUpdatedAtField, "updatedAt");
});

test("deriveChildUid and rate limiter behave deterministically and enforce window", () => {
  const uidA = deriveChildUid("550e8400-e29b-41d4-a716-446655440000");
  const uidB = deriveChildUid("550e8400-e29b-41d4-a716-446655440000");
  assert.equal(uidA, uidB);
  assert.match(uidA, /^child_[a-f0-9]{28}$/);
  assert.match(hashRateLimitKey("ip", "1.2.3.4", PROJECT_ID), /^ip_[a-f0-9]{32}$/);

  let state = null;
  for (let i = 0; i < 3; i += 1) {
    const step = evaluateRateLimit(state, 1000 + i, 3, 60_000);
    assert.equal(step.allowed, true);
    state = step.nextState;
  }
  assert.equal(evaluateRateLimit(state, 2000, 3, 60_000).allowed, false);
  assert.equal(evaluateRateLimit(state, 62_000, 3, 60_000).allowed, true);

  assert.equal(
    extractClientIp({ ip: "203.0.113.5", headers: { "x-forwarded-for": "1.1.1.1, 203.0.113.5" } }),
    "203.0.113.5"
  );
  assert.equal(
    extractClientIp({ headers: { "x-forwarded-for": "1.1.1.1, 198.51.100.7" } }),
    "198.51.100.7"
  );
  assert.equal(extractClientIp({ headers: {} }), "unknown");
});

test("generateLinkSessionId, validateBearerToken, and validateUnlinkBody enforce strict formats", () => {
  assert.equal(COLLECTION_CHILD_SESSIONS, "_child_sessions");
  const s1 = generateLinkSessionId();
  const s2 = generateLinkSessionId();
  assert.match(s1, /^[a-f0-9]{32}$/);
  assert.match(s2, /^[a-f0-9]{32}$/);
  assert.notEqual(s1, s2);
  assert.equal(constantTimeEquals(s1, s1), true);
  assert.equal(constantTimeEquals(s1, s2), false);
  assert.equal(constantTimeEquals("abc", "ab"), false);

  assert.equal(validateBearerToken("Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.sig-1_2"), "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.sig-1_2");
  assert.equal(validateBearerToken("bearer tok_abc.123"), "tok_abc.123");
  assert.equal(validateBearerToken(undefined), null);
  assert.equal(validateBearerToken("Basic abc123"), null);
  assert.equal(validateBearerToken("Bearer "), null);
  assert.equal(validateBearerToken("Bearer bad token with space"), null);
  assert.equal(validateBearerToken(`Bearer ${"a".repeat(9000)}`), null);

  assert.deepEqual(validateUnlinkBody(undefined), { ok: true, value: { deviceId: null } });
  assert.deepEqual(validateUnlinkBody(null), { ok: true, value: { deviceId: null } });
  assert.deepEqual(validateUnlinkBody({}), { ok: true, value: { deviceId: null } });
  assert.deepEqual(validateUnlinkBody({ deviceId: "550e8400-e29b-41d4-a716-446655440000" }), {
    ok: true,
    value: { deviceId: "550e8400-e29b-41d4-a716-446655440000" },
  });
  assert.equal(validateUnlinkBody([]).ok, false);
  assert.equal(validateUnlinkBody("str").ok, false);
  assert.equal(validateUnlinkBody({ deviceId: "../etc/passwd" }).ok, false);
  assert.equal(validateUnlinkBody({ deviceId: "short" }).ok, false);
});

test("validateChildTokenClaims and decideUnlinkAction enforce ownership and active linkSessionId", () => {
  const deviceId = "550e8400-e29b-41d4-a716-446655440000";
  const uid = deriveChildUid(deviceId);
  const sessionId = "0123456789abcdef0123456789abcdef";
  const validDecoded = {
    uid,
    role: "child",
    deviceId,
    parentUid: "parent_A",
    linkSessionId: sessionId,
  };

  const ok = validateChildTokenClaims(validDecoded, deviceId);
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.value, { uid, deviceId, parentUid: "parent_A", linkSessionId: sessionId });

  assert.equal(validateChildTokenClaims(null).status, 401);
  assert.equal(validateChildTokenClaims({ ...validDecoded, role: "parent" }).status, 403);
  assert.equal(validateChildTokenClaims({ ...validDecoded, role: undefined }).status, 403);
  assert.equal(validateChildTokenClaims({ ...validDecoded, linkSessionId: "not-hex" }).status, 403);
  assert.equal(validateChildTokenClaims({ ...validDecoded, uid: "child_wrong" }).status, 403);
  assert.equal(validateChildTokenClaims({ ...validDecoded, parentUid: "" }).status, 403);
  assert.equal(validateChildTokenClaims(validDecoded, "different-device-id").status, 403);

  const claims = ok.value;
  // Matching device and active session -> delete both and revoke refresh tokens
  assert.deepEqual(
    decideUnlinkAction({
      claims,
      deviceExists: true,
      deviceData: { parentUid: "parent_A" },
      sessionExists: true,
      sessionData: { activeSessionId: sessionId, parentUid: "parent_A" },
    }),
    { action: "DELETE_BOTH", shouldRevoke: true }
  );

  // Device re-paired to another parent -> forbid, never delete or revoke new owner's session
  assert.deepEqual(
    decideUnlinkAction({
      claims,
      deviceExists: true,
      deviceData: { parentUid: "parent_B" },
      sessionExists: true,
      sessionData: { activeSessionId: "fedcba9876543210fedcba9876543210", parentUid: "parent_B" },
    }),
    { action: "FORBIDDEN", shouldRevoke: false }
  );

  // Same parent quickly re-paired within 1 hour -> old linkSessionId must be rejected without revoking
  assert.deepEqual(
    decideUnlinkAction({
      claims,
      deviceExists: true,
      deviceData: { parentUid: "parent_A" },
      sessionExists: true,
      sessionData: { activeSessionId: "fedcba9876543210fedcba9876543210", parentUid: "parent_A" },
    }),
    { action: "FORBIDDEN", shouldRevoke: false }
  );

  // Device already deleted by Parent App, stale session doc still matches -> clean up session & revoke
  assert.deepEqual(
    decideUnlinkAction({
      claims,
      deviceExists: false,
      deviceData: null,
      sessionExists: true,
      sessionData: { activeSessionId: sessionId, parentUid: "parent_A" },
    }),
    { action: "DELETE_SESSION_ONLY", shouldRevoke: true }
  );

  // Device and session both already removed -> NOT_LINKED, no revoke
  assert.deepEqual(
    decideUnlinkAction({
      claims,
      deviceExists: false,
      deviceData: null,
      sessionExists: false,
      sessionData: null,
    }),
    { action: "NOT_LINKED", shouldRevoke: false }
  );
});
