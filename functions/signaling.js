"use strict";

const crypto = require("node:crypto");
const {
  COLLECTION_CHILD_SESSIONS,
  COLLECTION_DEVICES,
  DATABASE_ID,
  constantTimeEquals,
  deriveChildUid,
  sanitizeText,
} = require("./validation");

const DEVICE_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;
const SESSION_ID_REGEX = /^[A-Za-z0-9_-]{8,80}$/;
const LINK_SESSION_ID_REGEX = /^[a-f0-9]{32}$/;
const MAX_BEARER_TOKEN_LENGTH = 8 * 1024;
const BEARER_PREFIX_REGEX = /^Bearer\s+([A-Za-z0-9._~+/-]+=*)$/i;

const MAX_SIGNALING_BODY_BYTES = 64 * 1024;
const MAX_SDP_BYTES = 48 * 1024;
const MAX_ICE_SDP_BYTES = 4 * 1024;
const MAX_SESSIONS = 200;
const MAX_ICE_PER_SIDE = 120;
const SESSION_TTL_MS = 30 * 60 * 1000;

function extractBearerToken(authHeader) {
  if (typeof authHeader !== "string") return null;
  const trimmed = authHeader.trim();
  if (!trimmed || trimmed.length > MAX_BEARER_TOKEN_LENGTH) return null;
  const match = BEARER_PREFIX_REGEX.exec(trimmed);
  return match && match[1] ? match[1] : null;
}

const MAX_FCM_TOKEN_LENGTH = 4096;
const MIN_FCM_TOKEN_LENGTH = 16;
const FCM_DEAD_TOKEN_CODES = new Set([
  "messaging/registration-token-not-registered",
  "messaging/invalid-registration-token",
]);

function normalizeLens(raw) {
  const upper = sanitizeText(raw, 16).toUpperCase();
  return upper === "REAR" ? "REAR" : "FRONT";
}

function parseStrictLens(raw) {
  if (typeof raw !== "string") return null;
  const upper = raw.trim().toUpperCase();
  if (upper === "FRONT" || upper === "REAR") return upper;
  return null;
}

function sanitizeFcmToken(raw) {
  if (raw === null || raw === "") return "";
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (
    trimmed.length < MIN_FCM_TOKEN_LENGTH ||
    trimmed.length > MAX_FCM_TOKEN_LENGTH ||
    /\s/.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function sanitizeSdp(raw) {
  if (typeof raw !== "string") return null;
  let text = raw;
  if (!text.includes("\n") && !text.includes("\r") && (text.includes("\\r\\n") || text.includes("\\n"))) {
    text = text.replace(/\\r\\n/g, "\r\n").replace(/\\n/g, "\n");
  }
  const trimmedEdges = text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
  if (!trimmedEdges || trimmedEdges.toLowerCase() === "null" || !trimmedEdges.startsWith("v=0")) {
    return null;
  }
  const normalized =
    trimmedEdges.includes("\r") || trimmedEdges.includes("\n")
      ? (() => {
          const lines = trimmedEdges
            .replace(/\r\n/g, "\n")
            .replace(/\r/g, "\n")
            .split("\n")
            .map((line) => line.replace(/[ \t]+$/g, ""))
            .filter((line) => line.length > 0);
          if (lines.length === 0 || lines[0] !== "v=0") return null;
          return `${lines.join("\r\n")}\r\n`;
        })()
      : trimmedEdges;
  if (!normalized || Buffer.byteLength(normalized, "utf8") > MAX_SDP_BYTES) return null;
  return normalized;
}

function sanitizeCandidate(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const sdp = typeof raw.sdp === "string" ? raw.sdp.trim() : "";
  if (!sdp || Buffer.byteLength(sdp, "utf8") > MAX_ICE_SDP_BYTES) return null;
  const sdpMLineIndex =
    typeof raw.sdpMLineIndex === "number" &&
    Number.isInteger(raw.sdpMLineIndex) &&
    raw.sdpMLineIndex >= 0 &&
    raw.sdpMLineIndex <= 32
      ? raw.sdpMLineIndex
      : 0;
  const sdpMid =
    typeof raw.sdpMid === "string" && raw.sdpMid.trim().length > 0
      ? sanitizeText(raw.sdpMid, 64)
      : null;
  return { sdpMid, sdpMLineIndex, sdp };
}

function serializeSessionForRole(session, role, sinceIce) {
  if (!session) return null;
  const otherCandidates =
    role === "child" ? session.parentCandidates : session.childCandidates;
  const start = Math.max(0, Math.min(sinceIce, otherCandidates.length));
  return {
    sessionId: session.sessionId,
    deviceId: session.deviceId,
    parentUid: session.parentUid,
    parentName: session.parentName,
    phase: session.phase,
    consentApproved: session.consentApproved,
    cameraEnabled: session.cameraEnabled,
    audioEnabled: session.audioEnabled,
    cameraLens: session.cameraLens,
    cameraLensUpdatedAtMs: session.cameraLensUpdatedAtMs || session.updatedAtMs,
    endedReason: session.endedReason,
    offer: session.offer,
    answer: session.consentApproved ? session.answer : null,
    remoteCandidates: otherCandidates.slice(start),
    nextIceIndex: otherCandidates.length,
    updatedAtMs: session.updatedAtMs,
  };
}

function wipeSessionMedia(session, reason, nowMs) {
  session.phase = "ENDED";
  session.consentApproved = false;
  session.offer = null;
  session.answer = null;
  session.parentCandidates = [];
  session.childCandidates = [];
  session.endedReason = sanitizeText(reason, 64) || "STOPPED";
  session.updatedAtMs = nowMs;
}

function createSignalingHandlers({
  getDb,
  getAuthClient,
  getMessagingClient = null,
  logger = { warn() {}, error() {} },
  now = () => Date.now(),
  databaseId = DATABASE_ID,
}) {
  /** @type {Map<string, object>} */
  const sessionsById = new Map();
  /** @type {Map<string, string>} */
  const latestSessionIdByDevice = new Map();
  /** @type {Map<string, { token: string, parentUid: string, updatedAtMs: number }>} */
  const pushTokensByDevice = new Map();

  async function persistPushToken(deviceId, token, nowMs) {
    try {
      const ref = getDb(databaseId).collection(COLLECTION_CHILD_SESSIONS).doc(deviceId);
      if (ref && typeof ref.set === "function") {
        await ref.set(
          {
            fcmToken: token || null,
            fcmTokenUpdatedAtMs: nowMs,
          },
          { merge: true }
        );
      }
    } catch {
      logger.warn(`Unable to persist push token state for deviceId=${deviceId}`);
    }
  }

  async function resolvePushToken(deviceId, expectedParentUid) {
    const cached = pushTokensByDevice.get(deviceId);
    if (cached && cached.parentUid === expectedParentUid && cached.token) {
      return cached.token;
    }
    try {
      const snap = await getDb(databaseId).collection(COLLECTION_CHILD_SESSIONS).doc(deviceId).get();
      const data = snap && snap.exists ? snap.data() : null;
      if (
        data &&
        typeof data.fcmToken === "string" &&
        data.fcmToken.length >= MIN_FCM_TOKEN_LENGTH &&
        (!expectedParentUid || constantTimeEquals(data.parentUid || "", expectedParentUid))
      ) {
        pushTokensByDevice.set(deviceId, {
          token: data.fcmToken,
          parentUid: data.parentUid || expectedParentUid,
          updatedAtMs: data.fcmTokenUpdatedAtMs || now(),
        });
        return data.fcmToken;
      }
    } catch {
      logger.warn(`Unable to read stored push token for deviceId=${deviceId}`);
    }
    return null;
  }

  async function sendFcmDataPush(deviceId, expectedParentUid, data) {
    if (typeof getMessagingClient !== "function") return;
    let messaging;
    try {
      messaging = getMessagingClient();
    } catch {
      logger.warn("Firebase Messaging client unavailable; skipping push.");
      return;
    }
    if (!messaging || typeof messaging.send !== "function") return;

    const token = await resolvePushToken(deviceId, expectedParentUid);
    if (!token) return;

    const stringData = {};
    for (const [k, v] of Object.entries(data)) {
      stringData[k] = v === null || v === undefined ? "" : String(v);
    }

    try {
      await messaging.send({
        token,
        data: stringData,
        android: {
          priority: "high",
          ttl: 60 * 1000,
        },
      });
    } catch (err) {
      const code = err && typeof err.code === "string" ? err.code : "";
      if (FCM_DEAD_TOKEN_CODES.has(code)) {
        pushTokensByDevice.delete(deviceId);
        await persistPushToken(deviceId, "", now());
        logger.warn(`Cleared invalid FCM token for deviceId=${deviceId} (code=${code})`);
      } else {
        logger.warn(`FCM push failed for deviceId=${deviceId} (type=${stringData.type}, code=${code || "unknown"})`);
      }
    }
  }

  function pruneExpired(nowMs) {
    for (const [id, session] of sessionsById.entries()) {
      if (nowMs - session.updatedAtMs > SESSION_TTL_MS) {
        sessionsById.delete(id);
        if (latestSessionIdByDevice.get(session.deviceId) === id) {
          latestSessionIdByDevice.delete(session.deviceId);
        }
      }
    }
    while (sessionsById.size > MAX_SESSIONS) {
      const oldestKey = sessionsById.keys().next().value;
      const oldest = sessionsById.get(oldestKey);
      sessionsById.delete(oldestKey);
      if (oldest && latestSessionIdByDevice.get(oldest.deviceId) === oldestKey) {
        latestSessionIdByDevice.delete(oldest.deviceId);
      }
    }
  }

  async function authenticateCaller(req, res, deviceId) {
    if (!DEVICE_ID_REGEX.test(deviceId)) {
      res.status(400).json({ code: "INVALID_REQUEST", message: "A valid deviceId is required." });
      return null;
    }

    const token = extractBearerToken(req.headers && req.headers.authorization);
    if (!token) {
      res.status(401).json({ code: "UNAUTHENTICATED", message: "Missing Bearer ID token." });
      return null;
    }

    let decoded;
    try {
      decoded = await getAuthClient().verifyIdToken(token, true);
    } catch {
      res.status(401).json({ code: "UNAUTHENTICATED", message: "Invalid or revoked ID token." });
      return null;
    }

    const db = getDb(databaseId);

    if (decoded && decoded.role === "child") {
      const claimDeviceId = typeof decoded.deviceId === "string" ? decoded.deviceId : "";
      const claimParentUid = typeof decoded.parentUid === "string" ? decoded.parentUid : "";
      const claimLinkSessionId =
        typeof decoded.linkSessionId === "string" ? decoded.linkSessionId : "";
      const uid = typeof decoded.uid === "string" ? decoded.uid : "";

      if (
        !constantTimeEquals(claimDeviceId, deviceId) ||
        !claimParentUid ||
        !LINK_SESSION_ID_REGEX.test(claimLinkSessionId) ||
        !constantTimeEquals(uid, deriveChildUid(deviceId))
      ) {
        res.status(403).json({ code: "FORBIDDEN", message: "Child token claims do not match device." });
        return null;
      }

      const sessionSnap = await db.collection(COLLECTION_CHILD_SESSIONS).doc(deviceId).get();
      const sessionData = sessionSnap && sessionSnap.exists ? sessionSnap.data() : null;
      if (
        !sessionData ||
        !constantTimeEquals(sessionData.activeSessionId, claimLinkSessionId) ||
        !constantTimeEquals(sessionData.parentUid, claimParentUid)
      ) {
        res.status(403).json({ code: "FORBIDDEN", message: "Child link session is no longer active." });
        return null;
      }

      return { role: "child", uid, parentUid: claimParentUid, deviceId };
    }

    // Parent Google Sign-In ID token verification against `devices/{deviceId}.parentUid`
    const parentUid = decoded && typeof decoded.uid === "string" ? decoded.uid : "";
    if (!parentUid) {
      res.status(401).json({ code: "UNAUTHENTICATED", message: "Missing user identity." });
      return null;
    }
    const deviceSnap = await db.collection(COLLECTION_DEVICES).doc(deviceId).get();
    const deviceData = deviceSnap && deviceSnap.exists ? deviceSnap.data() : null;
    if (!deviceData || !constantTimeEquals(deviceData.parentUid, parentUid)) {
      res.status(403).json({ code: "FORBIDDEN", message: "Caller does not own this device." });
      return null;
    }

    return { role: "parent", uid: parentUid, parentUid, deviceId };
  }

  function resolveSession(deviceId, requestedSessionId) {
    if (requestedSessionId) {
      const found = sessionsById.get(requestedSessionId);
      if (!found || found.deviceId !== deviceId) return null;
      return found;
    }
    const latestId = latestSessionIdByDevice.get(deviceId);
    if (!latestId) return null;
    const found = sessionsById.get(latestId);
    if (!found || found.deviceId !== deviceId) return null;
    return found;
  }

  async function handleRequest(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (caller.role !== "parent") {
      res.status(403).json({ code: "FORBIDDEN", message: "Only linked parent may request live sessions." });
      return;
    }

    const cameraEnabled = body.cameraEnabled !== false;
    const audioEnabled = body.audioEnabled !== false;
    if (!cameraEnabled && !audioEnabled) {
      res.status(400).json({ code: "INVALID_REQUEST", message: "Enable camera or microphone." });
      return;
    }

    const nowMs = now();
    pruneExpired(nowMs);

    const rawSessionId = sanitizeText(body.sessionId, 80);
    const sessionId =
      rawSessionId && SESSION_ID_REGEX.test(rawSessionId)
        ? rawSessionId
        : `sess_${crypto.randomBytes(12).toString("hex")}`;

    const prevId = latestSessionIdByDevice.get(deviceId);
    let replacedSessionId = null;
    if (prevId && prevId !== sessionId) {
      const prev = sessionsById.get(prevId);
      if (prev && prev.phase !== "ENDED") {
        wipeSessionMedia(prev, "REPLACED", nowMs);
        replacedSessionId = prev.sessionId;
      }
    }

    const session = {
      sessionId,
      deviceId,
      parentUid: caller.parentUid,
      parentName: sanitizeText(body.parentName, 80) || null,
      phase: "REQUESTING",
      consentApproved: false,
      cameraEnabled,
      audioEnabled,
      cameraLens: normalizeLens(body.cameraLens),
      cameraLensUpdatedAtMs: nowMs,
      endedReason: null,
      offer: null,
      answer: null,
      parentCandidates: [],
      childCandidates: [],
      updatedAtMs: nowMs,
    };
    sessionsById.set(sessionId, session);
    latestSessionIdByDevice.set(deviceId, sessionId);

    if (replacedSessionId) {
      await sendFcmDataPush(deviceId, caller.parentUid, {
        type: "LIVE_CAMERA_CANCEL",
        sessionId: replacedSessionId,
        deviceId,
        reason: "REPLACED",
      });
    }
    await sendFcmDataPush(deviceId, caller.parentUid, {
      type: "LIVE_CAMERA_REQUEST",
      sessionId: session.sessionId,
      deviceId: session.deviceId,
      parentName: session.parentName || "",
      cameraEnabled: session.cameraEnabled,
      audioEnabled: session.audioEnabled,
      cameraLens: session.cameraLens,
      updatedAtMs: session.updatedAtMs,
    });

    res.status(200).json({ session: serializeSessionForRole(session, "parent", 0) });
  }

  async function handleRespond(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const sessionId = sanitizeText(body.sessionId, 80);
    const action = sanitizeText(body.action, 16).toUpperCase();

    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (caller.role !== "child") {
      res.status(403).json({ code: "FORBIDDEN", message: "Only the child device may respond to consent." });
      return;
    }

    const session = resolveSession(deviceId, sessionId);
    if (!session) {
      res.status(404).json({ code: "SESSION_NOT_FOUND", message: "Signaling session not found." });
      return;
    }

    const nowMs = now();
    if (action === "REJECT") {
      wipeSessionMedia(session, "CHILD_REJECTED", nowMs);
      await sendFcmDataPush(deviceId, caller.parentUid, {
        type: "LIVE_CAMERA_CANCEL",
        sessionId: session.sessionId,
        deviceId,
        reason: "CHILD_REJECTED",
      });
      res.status(200).json({ session: serializeSessionForRole(session, "child", 0) });
      return;
    }
    if (action !== "APPROVE") {
      res.status(400).json({ code: "INVALID_REQUEST", message: "action must be APPROVE or REJECT." });
      return;
    }
    if (session.phase === "ENDED") {
      res.status(200).json({ session: serializeSessionForRole(session, "child", 0) });
      return;
    }

    session.consentApproved = true;
    session.phase = "CONNECTING";
    session.updatedAtMs = nowMs;
    await sendFcmDataPush(deviceId, caller.parentUid, {
      type: "LIVE_CAMERA_CANCEL",
      sessionId: session.sessionId,
      deviceId,
      reason: "APPROVED",
    });
    res.status(200).json({ session: serializeSessionForRole(session, "child", 0) });
  }

  async function handleOffer(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const sessionId = sanitizeText(body.sessionId, 80);
    const sdp = sanitizeSdp(body.sdp);
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (caller.role !== "parent") {
      res.status(403).json({ code: "FORBIDDEN", message: "Only linked parent may post SDP offer." });
      return;
    }
    if (!sdp) {
      const rawLen = typeof body.sdp === "string" ? Buffer.byteLength(body.sdp, "utf8") : 0;
      logger.warn(`Rejected invalid Parent Offer SDP (sessionId=${sessionId || "missing"}, bytes=${rawLen})`);
      res.status(400).json({ code: "INVALID_REQUEST", message: "Valid SDP offer is required." });
      return;
    }
    const session = resolveSession(deviceId, sessionId);
    if (!session || session.phase === "ENDED") {
      res.status(404).json({ code: "SESSION_NOT_FOUND", message: "Active signaling session not found." });
      return;
    }
    session.offer = { type: "offer", sdp };
    session.updatedAtMs = now();
    res.status(200).json({ ok: true, session: serializeSessionForRole(session, "parent", 0) });
  }

  async function handleAnswer(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const sessionId = sanitizeText(body.sessionId, 80);
    const sdp = sanitizeSdp(body.sdp);
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (caller.role !== "child") {
      res.status(403).json({ code: "FORBIDDEN", message: "Only child device may post SDP answer." });
      return;
    }
    if (!sdp) {
      const rawLen = typeof body.sdp === "string" ? Buffer.byteLength(body.sdp, "utf8") : 0;
      logger.warn(`Rejected invalid Child Answer SDP (sessionId=${sessionId || "missing"}, bytes=${rawLen})`);
      res.status(400).json({ code: "INVALID_REQUEST", message: "Valid SDP answer is required." });
      return;
    }
    const session = resolveSession(deviceId, sessionId);
    if (!session || session.phase === "ENDED") {
      res.status(404).json({ code: "SESSION_NOT_FOUND", message: "Active signaling session not found." });
      return;
    }
    if (!session.consentApproved) {
      res.status(403).json({
        code: "CONSENT_REQUIRED",
        message: "Child must explicitly approve before sending WebRTC answer.",
      });
      return;
    }
    session.answer = { type: "answer", sdp };
    session.phase = "CONNECTED";
    session.updatedAtMs = now();
    res.status(200).json({ ok: true, session: serializeSessionForRole(session, "child", 0) });
  }

  async function handleIce(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const sessionId = sanitizeText(body.sessionId, 80);
    const candidate = sanitizeCandidate(body.candidate);
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (!candidate) {
      res.status(400).json({ code: "INVALID_REQUEST", message: "Valid ICE candidate is required." });
      return;
    }
    const session = resolveSession(deviceId, sessionId);
    if (!session || session.phase === "ENDED") {
      res.status(404).json({ code: "SESSION_NOT_FOUND", message: "Active signaling session not found." });
      return;
    }
    if (caller.role === "child" && !session.consentApproved) {
      res.status(403).json({
        code: "CONSENT_REQUIRED",
        message: "Child must explicitly approve before sending ICE candidates.",
      });
      return;
    }
    const target = caller.role === "parent" ? session.parentCandidates : session.childCandidates;
    if (target.length < MAX_ICE_PER_SIDE) {
      target.push(candidate);
    }
    session.updatedAtMs = now();
    res.status(200).json({ ok: true });
  }

  async function handleCamera(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const sessionId = sanitizeText(body.sessionId, 80);
    const targetLens = parseStrictLens(body.cameraLens);
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (!targetLens) {
      res.status(400).json({ code: "INVALID_REQUEST", message: "cameraLens must be FRONT or REAR." });
      return;
    }
    const session = resolveSession(deviceId, sessionId);
    if (!session || session.phase === "ENDED") {
      res.status(404).json({ code: "SESSION_NOT_FOUND", message: "Active signaling session not found." });
      return;
    }
    if (caller.role === "child" && !session.consentApproved) {
      res.status(403).json({
        code: "CONSENT_REQUIRED",
        message: "Child must explicitly approve before updating camera lens.",
      });
      return;
    }

    if (session.cameraLens === targetLens) {
      res.status(200).json({
        ok: true,
        changed: false,
        session: serializeSessionForRole(session, caller.role, 0),
      });
      return;
    }

    const nowMs = now();
    session.cameraLens = targetLens;
    session.cameraLensUpdatedAtMs = nowMs;
    session.updatedAtMs = nowMs;
    res.status(200).json({
      ok: true,
      changed: true,
      session: serializeSessionForRole(session, caller.role, 0),
    });
  }

  async function handleRegisterPushToken(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;
    if (caller.role !== "child") {
      res.status(403).json({ code: "FORBIDDEN", message: "Only child device may register push token." });
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(body, "fcmToken")) {
      res.status(400).json({ code: "INVALID_REQUEST", message: "fcmToken field is required." });
      return;
    }
    const token = sanitizeFcmToken(body.fcmToken);
    if (token === null) {
      res.status(400).json({ code: "INVALID_REQUEST", message: "Invalid fcmToken format." });
      return;
    }
    const nowMs = now();
    if (!token) {
      pushTokensByDevice.delete(deviceId);
    } else {
      pushTokensByDevice.set(deviceId, {
        token,
        parentUid: caller.parentUid,
        updatedAtMs: nowMs,
      });
    }
    await persistPushToken(deviceId, token, nowMs);
    res.status(200).json({ ok: true, registered: Boolean(token) });
  }

  async function handleStop(req, res) {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const deviceId = sanitizeText(body.deviceId, 64);
    const sessionId = sanitizeText(body.sessionId, 80) || null;
    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;

    const session = resolveSession(deviceId, sessionId);
    if (session) {
      const reason = caller.role === "child" ? "CHILD_STOPPED" : "PARENT_STOPPED";
      wipeSessionMedia(session, reason, now());
      await sendFcmDataPush(deviceId, caller.parentUid, {
        type: "LIVE_CAMERA_CANCEL",
        sessionId: session.sessionId,
        deviceId,
        reason,
      });
    }
    res.status(200).json({ ok: true });
  }

  async function handlePoll(req, res) {
    const query = req.query || {};
    const deviceId = sanitizeText(query.deviceId, 64);
    const sessionId = sanitizeText(query.sessionId, 80) || null;
    const sinceRaw = Number.parseInt(String(query.sinceIce || "0"), 10);
    const sinceIce = Number.isInteger(sinceRaw) && sinceRaw >= 0 ? sinceRaw : 0;

    const caller = await authenticateCaller(req, res, deviceId);
    if (!caller) return;

    pruneExpired(now());
    const session = resolveSession(deviceId, sessionId);
    if (!session) {
      res.status(200).json({ session: null });
      return;
    }
    if (caller.role === "child" && session.parentUid !== caller.parentUid) {
      logger.warn("Blocked cross-parent signaling poll attempt");
      res.status(403).json({ code: "FORBIDDEN", message: "Parent mismatch." });
      return;
    }
    res.status(200).json({
      session: serializeSessionForRole(session, caller.role, sinceIce),
    });
  }

  return {
    handleRequest,
    handleRespond,
    handleOffer,
    handleAnswer,
    handleIce,
    handleCamera,
    handleRegisterPushToken,
    handleStop,
    handlePoll,
    MAX_SIGNALING_BODY_BYTES,
  };
}

module.exports = {
  MAX_SIGNALING_BODY_BYTES,
  createSignalingHandlers,
};
