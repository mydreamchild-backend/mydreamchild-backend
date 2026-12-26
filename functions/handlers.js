"use strict";

const {
  COLLECTION_CHILD_SESSIONS,
  COLLECTION_DEVICES,
  COLLECTION_PAIRING_CODES,
  COLLECTION_PARENTS,
  COLLECTION_RATE_LIMITS,
  MAX_BODY_BYTES,
  buildInitialDeviceDocument,
  checkPairingCodeRecord,
  decideUnlinkAction,
  deriveChildUid,
  evaluateRateLimit,
  extractClientIp,
  generateLinkSessionId,
  hashRateLimitKey,
  readSchemaConfig,
  sanitizeText,
  validateBearerToken,
  validateChildTokenClaims,
  validateClaimBody,
  validateUnlinkBody,
} = require("./validation");

const AUTH_REJECT_CODES = new Set([
  "auth/id-token-expired",
  "auth/id-token-revoked",
  "auth/invalid-id-token",
  "auth/argument-error",
  "auth/user-disabled",
  "auth/user-not-found",
]);

class ClaimError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function setSecurityHeaders(res) {
  res.set("Cache-Control", "no-store");
  res.set("X-Content-Type-Options", "nosniff");
  res.set("X-Frame-Options", "DENY");
  res.set("Referrer-Policy", "no-referrer");
}

function createPairingHandlers({ getDb, getAuthClient, FieldValue, logger, now = Date.now }) {
  async function consumeRateLimit(db, docKey, nowMillis) {
    const ref = db.collection(COLLECTION_RATE_LIMITS).doc(docKey);
    return db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const result = evaluateRateLimit(snap.exists ? snap.data() : null, nowMillis);
      tx.set(
        ref,
        {
          count: result.nextState.count,
          windowStartMillis: result.nextState.windowStartMillis,
          updatedAt: FieldValue.serverTimestamp(),
        },
        { merge: true }
      );
      return result.allowed;
    });
  }

  async function revertClaimBestEffort(
    db,
    code,
    childUid,
    deviceId,
    parentUid,
    linkSessionId,
    previousDevice,
    previousSession,
    previousCodeUpdatedAt
  ) {
    try {
      const codeRef = db.collection(COLLECTION_PAIRING_CODES).doc(code);
      const deviceRef = db.collection(COLLECTION_DEVICES).doc(deviceId);
      const sessionRef = db.collection(COLLECTION_CHILD_SESSIONS).doc(deviceId);
      await db.runTransaction(async (tx) => {
        const [codeSnap, deviceSnap, sessionSnap] = await Promise.all([
          tx.get(codeRef),
          tx.get(deviceRef),
          tx.get(sessionRef),
        ]);
        if (!codeSnap.exists) return;
        const data = codeSnap.data();
        if (
          data.claimed === true &&
          data.claimedByUid === childUid &&
          data.claimedDeviceId === deviceId
        ) {
          const revertPayload = {
            claimed: false,
            claimedByUid: FieldValue.delete(),
            claimedDeviceId: FieldValue.delete(),
            claimedAt: FieldValue.delete(),
          };
          if (previousCodeUpdatedAt !== undefined && previousCodeUpdatedAt !== null) {
            revertPayload.updatedAt = previousCodeUpdatedAt;
          }
          tx.update(codeRef, revertPayload);
          if (deviceSnap.exists && deviceSnap.data().parentUid === parentUid) {
            if (previousDevice) {
              tx.set(deviceRef, previousDevice);
            } else {
              tx.delete(deviceRef);
            }
          }
          if (sessionSnap.exists && sessionSnap.data().activeSessionId === linkSessionId) {
            if (previousSession) {
              tx.set(sessionRef, previousSession);
            } else {
              tx.delete(sessionRef);
            }
          }
        }
      });
    } catch (revertErr) {
      logger.error("Failed to revert pairing code claim after token error", {
        code: revertErr && revertErr.code ? revertErr.code : "UNKNOWN",
      });
    }
  }

  async function handleClaimPairingCode(req, res) {
    setSecurityHeaders(res);

    if (req.method !== "POST") {
      res.status(405).json({ code: "METHOD_NOT_ALLOWED", message: "Only POST requests are allowed." });
      return;
    }

    const contentType = String((req.headers && req.headers["content-type"]) || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      res.status(415).json({ code: "UNSUPPORTED_MEDIA_TYPE", message: "Content-Type must be application/json." });
      return;
    }

    if (req.rawBody && req.rawBody.length > MAX_BODY_BYTES) {
      res.status(413).json({ code: "PAYLOAD_TOO_LARGE", message: "Request body exceeds size limit." });
      return;
    }

    const parsed = validateClaimBody(req.body);
    if (!parsed.ok) {
      res.status(parsed.status).json({ code: parsed.code, message: parsed.message });
      return;
    }

    const input = parsed.value;
    const config = readSchemaConfig(process.env);
    // Always target the explicit named Firestore database (never the default database).
    const db = getDb(config.databaseId);
    const nowMillis = now();
    const clientIp = extractClientIp(req);
    const ipKey = hashRateLimitKey("ip", clientIp, config.rateLimitSalt);
    const deviceKey = hashRateLimitKey("dev", input.deviceId, config.rateLimitSalt);

    try {
      const [ipAllowed, deviceAllowed] = await Promise.all([
        consumeRateLimit(db, ipKey, nowMillis),
        consumeRateLimit(db, deviceKey, nowMillis),
      ]);

      if (!ipAllowed || !deviceAllowed) {
        res.status(429).json({
          code: "RATE_LIMITED",
          message: "Too many pairing attempts. Please wait a moment and try again.",
        });
        return;
      }

      const childUid = deriveChildUid(input.deviceId);
      const linkSessionId = generateLinkSessionId();
      const codeRef = db.collection(COLLECTION_PAIRING_CODES).doc(input.code);
      const deviceRef = db.collection(COLLECTION_DEVICES).doc(input.deviceId);
      const sessionRef = db.collection(COLLECTION_CHILD_SESSIONS).doc(input.deviceId);

      const claimedInfo = await db.runTransaction(async (tx) => {
        const [codeSnap, deviceSnap, sessionSnap] = await Promise.all([
          tx.get(codeRef),
          tx.get(deviceRef),
          tx.get(sessionRef),
        ]);
        if (!codeSnap.exists) {
          throw new ClaimError(404, "INVALID_CODE", "Pairing code was not found.");
        }

        const check = checkPairingCodeRecord(codeSnap.data(), nowMillis, config);
        if (!check.ok) {
          throw new ClaimError(check.status, check.code, check.message);
        }

        const existingCode = codeSnap.data() || {};
        const existingDevice = deviceSnap.exists ? deviceSnap.data() : null;
        const existingSession = sessionSnap.exists ? sessionSnap.data() : null;
        const serverTimestamp = FieldValue.serverTimestamp();
        const deviceDoc = buildInitialDeviceDocument({
          parentUid: check.parentUid,
          pairingChildLabel: check.childLabel,
          input,
          existingDevice,
          nowMillis,
          serverTimestamp,
          config,
        });

        tx.update(codeRef, {
          claimed: true,
          claimedByUid: childUid,
          claimedDeviceId: input.deviceId,
          claimedAt: serverTimestamp,
          [config.pairingUpdatedAtField]: serverTimestamp,
        });
        tx.set(deviceRef, deviceDoc);
        tx.set(sessionRef, {
          activeSessionId: linkSessionId,
          parentUid: check.parentUid,
          deviceId: input.deviceId,
          createdAt: serverTimestamp,
          updatedAt: serverTimestamp,
        });

        return {
          parentUid: check.parentUid,
          parentName: check.parentName,
          linkSessionId,
          previousDevice: existingDevice,
          previousSession: existingSession,
          previousCodeUpdatedAt: existingCode[config.pairingUpdatedAtField] ?? null,
        };
      });

      let parentDisplayName = claimedInfo.parentName;
      if (!parentDisplayName) {
        try {
          const parentSnap = await db.collection(COLLECTION_PARENTS).doc(claimedInfo.parentUid).get();
          if (parentSnap.exists) {
            const parentData = parentSnap.data() || {};
            parentDisplayName =
              sanitizeText(parentData.displayName, 80) || sanitizeText(parentData.name, 80) || null;
          }
        } catch (lookupErr) {
          logger.warn("Optional parent display name lookup failed", {
            code: lookupErr && lookupErr.code ? lookupErr.code : "UNKNOWN",
          });
        }
      }

      let customToken;
      try {
        customToken = await getAuthClient().createCustomToken(childUid, {
          role: "child",
          deviceId: input.deviceId,
          parentUid: claimedInfo.parentUid,
          linkSessionId: claimedInfo.linkSessionId,
        });
      } catch (tokenErr) {
        logger.error("Failed to create Firebase Custom Token for child device", {
          code: tokenErr && tokenErr.code ? tokenErr.code : "UNKNOWN",
          deviceKey,
        });
        await revertClaimBestEffort(
          db,
          input.code,
          childUid,
          input.deviceId,
          claimedInfo.parentUid,
          claimedInfo.linkSessionId,
          claimedInfo.previousDevice,
          claimedInfo.previousSession,
          claimedInfo.previousCodeUpdatedAt
        );
        res.status(500).json({
          code: "INTERNAL_ERROR",
          message: "Unable to issue device session token. Verify Firebase Admin credentials.",
        });
        return;
      }

      res.status(200).json({
        customToken,
        parentUid: claimedInfo.parentUid,
        parentDisplayName,
        deviceId: input.deviceId,
        linkedAtEpochMillis: nowMillis,
      });
    } catch (err) {
      if (err instanceof ClaimError) {
        res.status(err.status).json({ code: err.code, message: err.message });
        return;
      }
      logger.error("Unexpected error while claiming pairing code", {
        code: err && err.code ? err.code : "UNKNOWN",
        deviceKey,
      });
      res.status(500).json({
        code: "INTERNAL_ERROR",
        message: "Unable to complete pairing right now.",
      });
    }
  }

  async function handleUnlinkDevice(req, res) {
    setSecurityHeaders(res);

    if (req.method !== "POST") {
      res.status(405).json({ code: "METHOD_NOT_ALLOWED", message: "Only POST requests are allowed." });
      return;
    }

    const contentType = String((req.headers && req.headers["content-type"]) || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      res.status(415).json({ code: "UNSUPPORTED_MEDIA_TYPE", message: "Content-Type must be application/json." });
      return;
    }

    if (req.rawBody && req.rawBody.length > MAX_BODY_BYTES) {
      res.status(413).json({ code: "PAYLOAD_TOO_LARGE", message: "Request body exceeds size limit." });
      return;
    }

    const idToken = validateBearerToken(req.headers && req.headers.authorization);
    if (!idToken) {
      res.status(401).json({ code: "UNAUTHENTICATED", message: "Missing or invalid Bearer token." });
      return;
    }

    const parsedBody = validateUnlinkBody(req.body);
    if (!parsedBody.ok) {
      res.status(parsedBody.status).json({ code: parsedBody.code, message: parsedBody.message });
      return;
    }

    const config = readSchemaConfig(process.env);
    const db = getDb(config.databaseId);
    const nowMillis = now();
    const clientIp = extractClientIp(req);
    const ipKey = hashRateLimitKey("unlink_ip", clientIp, config.rateLimitSalt);

    let uidKey = "unknown";
    try {
      const ipAllowed = await consumeRateLimit(db, ipKey, nowMillis);
      if (!ipAllowed) {
        res.status(429).json({
          code: "RATE_LIMITED",
          message: "Too many unlink attempts. Please wait a moment and try again.",
        });
        return;
      }

      let decoded;
      try {
        decoded = await getAuthClient().verifyIdToken(idToken, true);
      } catch (authErr) {
        const errCode = authErr && authErr.code ? authErr.code : "UNKNOWN";
        if (AUTH_REJECT_CODES.has(errCode)) {
          res.status(401).json({ code: "UNAUTHENTICATED", message: "Invalid or revoked device session." });
          return;
        }
        logger.error("Unexpected Firebase Auth error verifying unlink token", { code: errCode, ipKey });
        res.status(500).json({ code: "INTERNAL_ERROR", message: "Unable to verify device session right now." });
        return;
      }

      uidKey = hashRateLimitKey("unlink_uid", String(decoded.uid || ""), config.rateLimitSalt);
      const uidAllowed = await consumeRateLimit(db, uidKey, nowMillis);
      if (!uidAllowed) {
        res.status(429).json({
          code: "RATE_LIMITED",
          message: "Too many unlink attempts. Please wait a moment and try again.",
        });
        return;
      }

      const claimsCheck = validateChildTokenClaims(decoded, parsedBody.value.deviceId);
      if (!claimsCheck.ok) {
        res.status(claimsCheck.status).json({ code: claimsCheck.code, message: claimsCheck.message });
        return;
      }
      const claims = claimsCheck.value;
      const deviceRef = db.collection(COLLECTION_DEVICES).doc(claims.deviceId);
      const sessionRef = db.collection(COLLECTION_CHILD_SESSIONS).doc(claims.deviceId);

      const outcome = await db.runTransaction(async (tx) => {
        const [deviceSnap, sessionSnap] = await Promise.all([tx.get(deviceRef), tx.get(sessionRef)]);
        const decision = decideUnlinkAction({
          claims,
          deviceExists: deviceSnap.exists,
          deviceData: deviceSnap.exists ? deviceSnap.data() : null,
          sessionExists: sessionSnap.exists,
          sessionData: sessionSnap.exists ? sessionSnap.data() : null,
        });

        if (decision.action === "FORBIDDEN") {
          throw new ClaimError(403, "FORBIDDEN", "Token is not authorized to unlink this device.");
        }
        if (decision.action === "DELETE_BOTH") {
          tx.delete(deviceRef);
          tx.delete(sessionRef);
          return { status: 200, shouldRevoke: true };
        }
        if (decision.action === "DELETE_SESSION_ONLY") {
          tx.delete(sessionRef);
          return { status: 404, shouldRevoke: true };
        }
        return { status: 404, shouldRevoke: false };
      });

      if (outcome.shouldRevoke) {
        try {
          await getAuthClient().revokeRefreshTokens(claims.uid);
        } catch (revokeErr) {
          logger.warn("Failed to revoke child refresh tokens after unlink", {
            code: revokeErr && revokeErr.code ? revokeErr.code : "UNKNOWN",
            uidKey,
          });
        }
      }

      if (outcome.status === 404) {
        res.status(404).json({ code: "NOT_LINKED", message: "Device is already unlinked." });
        return;
      }

      res.status(200).json({ unlinked: true, deviceId: claims.deviceId });
    } catch (err) {
      if (err instanceof ClaimError) {
        res.status(err.status).json({ code: err.code, message: err.message });
        return;
      }
      logger.error("Unexpected error while unlinking device", {
        code: err && err.code ? err.code : "UNKNOWN",
        uidKey,
      });
      res.status(500).json({
        code: "INTERNAL_ERROR",
        message: "Unable to complete unlink right now.",
      });
    }
  }

  return {
    handleClaimPairingCode,
    handleUnlinkDevice,
  };
}

module.exports = {
  AUTH_REJECT_CODES,
  ClaimError,
  createPairingHandlers,
  setSecurityHeaders,
};
