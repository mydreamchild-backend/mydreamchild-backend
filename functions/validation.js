"use strict";

const crypto = require("node:crypto");

const PROJECT_ID = "gen-lang-client-0213029068";
const DATABASE_ID = "ai-studio-android-mydream-16f8c60f-23b4-404b-be0e-08d2285f8d87";
const COLLECTION_PAIRING_CODES = "pairing_codes";
const COLLECTION_DEVICES = "devices";
const COLLECTION_PARENTS = "parents";
const COLLECTION_RATE_LIMITS = "_pairing_rate_limits";
const COLLECTION_CHILD_SESSIONS = "_child_sessions";

const PAIRING_EXPIRY_MINUTES = 10;
const PAIRING_EXPIRY_MS = PAIRING_EXPIRY_MINUTES * 60 * 1000;
const RATE_LIMIT_MAX_ATTEMPTS = 10;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const MAX_BODY_BYTES = 8 * 1024;
const MAX_BEARER_TOKEN_LENGTH = 8 * 1024;

const CODE_REGEX = /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{6}$/;
const DEVICE_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;
const LINK_SESSION_ID_REGEX = /^[a-f0-9]{32}$/;
const BEARER_PREFIX_REGEX = /^Bearer\s+([A-Za-z0-9._~+/-]+=*)$/i;
const ALLOWED_CONNECTIVITY = new Set(["WIFI", "CELLULAR", "ETHERNET", "OTHER", "NONE"]);
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/g;

function readSchemaConfig(env = process.env) {
  return {
    databaseId: sanitizeText(env.FIRESTORE_DATABASE_ID, 128) || DATABASE_ID,
    pairingParentUidField: sanitizeText(env.PAIRING_PARENT_UID_FIELD, 64) || "parentUid",
    pairingExpiresAtField: sanitizeText(env.PAIRING_EXPIRES_AT_FIELD, 64) || "expiresAt",
    pairingCreatedAtField: sanitizeText(env.PAIRING_CREATED_AT_FIELD, 64) || "createdAt",
    pairingUpdatedAtField: sanitizeText(env.PAIRING_UPDATED_AT_FIELD, 64) || "updatedAt",
    pairingParentNameField: sanitizeText(env.PAIRING_PARENT_NAME_FIELD, 64) || "parentName",
    pairingChildLabelField: sanitizeText(env.PAIRING_CHILD_LABEL_FIELD, 64) || "childLabel",
    onlineStatus: sanitizeText(env.DEVICE_STATUS_ONLINE, 40) || "ONLINE",
    offlineStatus: sanitizeText(env.DEVICE_STATUS_OFFLINE, 40) || "OFFLINE",
    wifiConnected: sanitizeText(env.DEVICE_WIFI_CONNECTED, 80) || "Connected",
    wifiDisconnected: sanitizeText(env.DEVICE_WIFI_DISCONNECTED, 80) || "Disconnected",
    mobileConnected: sanitizeText(env.DEVICE_MOBILE_CONNECTED, 80) || "Connected",
    mobileDisconnected: sanitizeText(env.DEVICE_MOBILE_DISCONNECTED, 80) || "Disconnected",
    internetOnline: sanitizeText(env.DEVICE_INTERNET_ONLINE, 60) || "Online",
    internetOffline: sanitizeText(env.DEVICE_INTERNET_OFFLINE, 60) || "Offline",
    networkLabelWifi: sanitizeText(env.DEVICE_NET_WIFI, 40) || "Wi-Fi",
    networkLabelMobile: sanitizeText(env.DEVICE_NET_MOBILE, 40) || "Mobile Data",
    networkLabelEthernet: sanitizeText(env.DEVICE_NET_ETHERNET, 40) || "Ethernet",
    networkLabelOther: sanitizeText(env.DEVICE_NET_OTHER, 40) || "Connected",
    networkLabelNone: sanitizeText(env.DEVICE_NET_NONE, 40) || "Offline",
    lastSeenFormat: sanitizeText(env.DEVICE_LAST_SEEN_FORMAT, 32) || "ISO_8601_STRING",
    rateLimitSalt: sanitizeText(env.RATE_LIMIT_SALT, 128) || PROJECT_ID,
  };
}

function sanitizeText(value, maxLen) {
  if (typeof value !== "string") return "";
  return value.replace(CONTROL_CHARS_REGEX, "").trim().slice(0, maxLen);
}

function validateClaimBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "Request body must be a JSON object.",
    };
  }

  const rawCode = sanitizeText(body.code, 16).toUpperCase();
  if (!CODE_REGEX.test(rawCode)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CODE",
      message: "Pairing code must be exactly 6 uppercase letters or digits.",
    };
  }

  const deviceId = sanitizeText(body.deviceId, 64);
  if (!DEVICE_ID_REGEX.test(deviceId)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "A valid deviceId is required.",
    };
  }

  const manufacturer = sanitizeText(body.manufacturer, 60) || "Unknown";
  const model = sanitizeText(body.model, 60) || "Unknown";
  const fallbackName = `${manufacturer} ${model}`.trim().slice(0, 80) || "Child Device";
  const deviceName = sanitizeText(body.deviceName, 80) || fallbackName;
  const androidVersion = sanitizeText(body.androidVersion, 40) || "Unknown";

  let apiLevel = null;
  if (body.apiLevel !== undefined && body.apiLevel !== null) {
    if (typeof body.apiLevel !== "number" || !Number.isInteger(body.apiLevel) || body.apiLevel < 26 || body.apiLevel > 100) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "apiLevel must be an integer between 26 and 100.",
      };
    }
    apiLevel = body.apiLevel;
  }

  let batteryPercent = null;
  if (body.batteryPercent !== undefined && body.batteryPercent !== null) {
    if (
      typeof body.batteryPercent !== "number" ||
      !Number.isInteger(body.batteryPercent) ||
      body.batteryPercent < 0 ||
      body.batteryPercent > 100
    ) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "batteryPercent must be an integer between 0 and 100.",
      };
    }
    batteryPercent = body.batteryPercent;
  }

  let charging = null;
  if (body.charging !== undefined && body.charging !== null) {
    if (typeof body.charging !== "boolean") {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "charging must be a boolean.",
      };
    }
    charging = body.charging;
  }

  let online = null;
  if (body.online !== undefined && body.online !== null) {
    if (typeof body.online !== "boolean") {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "online must be a boolean.",
      };
    }
    online = body.online;
  }

  let connectivityType = "NONE";
  if (body.connectivityType !== undefined && body.connectivityType !== null) {
    const normalized = sanitizeText(body.connectivityType, 20).toUpperCase();
    if (!ALLOWED_CONNECTIVITY.has(normalized)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "connectivityType is invalid.",
      };
    }
    connectivityType = normalized;
  }

  return {
    ok: true,
    value: {
      code: rawCode,
      deviceId,
      deviceName,
      manufacturer,
      model,
      androidVersion,
      apiLevel,
      batteryPercent,
      charging,
      online,
      connectivityType,
    },
  };
}

function extractEpochMillis(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    // Support epoch seconds as well as epoch milliseconds.
    return raw < 1e12 ? Math.trunc(raw * 1000) : Math.trunc(raw);
  }
  if (typeof raw === "string" && raw.trim().length > 0) {
    const parsed = Date.parse(raw.trim());
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
  }
  if (raw instanceof Date && Number.isFinite(raw.getTime())) {
    return raw.getTime();
  }
  if (typeof raw === "object") {
    if (typeof raw.toMillis === "function") {
      const ms = raw.toMillis();
      return Number.isFinite(ms) ? ms : null;
    }
    if (typeof raw.seconds === "number" && Number.isFinite(raw.seconds)) {
      const nanos = typeof raw.nanoseconds === "number" ? raw.nanoseconds : 0;
      return Math.trunc(raw.seconds * 1000 + nanos / 1e6);
    }
    if (typeof raw._seconds === "number" && Number.isFinite(raw._seconds)) {
      const nanos = typeof raw._nanoseconds === "number" ? raw._nanoseconds : 0;
      return Math.trunc(raw._seconds * 1000 + nanos / 1e6);
    }
  }
  return null;
}

function checkPairingCodeRecord(record, nowMillis, config) {
  if (!record || typeof record !== "object") {
    return {
      ok: false,
      status: 404,
      code: "INVALID_CODE",
      message: "Pairing code was not found.",
    };
  }

  if (
    record.claimed === true ||
    sanitizeText(record.claimedByUid, 128).length > 0 ||
    sanitizeText(record.claimedDeviceId, 64).length > 0
  ) {
    return {
      ok: false,
      status: 409,
      code: "ALREADY_CLAIMED",
      message: "This pairing code has already been used.",
    };
  }

  let expiresAtMillis = extractEpochMillis(record[config.pairingExpiresAtField]);
  if (expiresAtMillis === null) {
    const createdAtMillis = extractEpochMillis(record[config.pairingCreatedAtField]);
    if (createdAtMillis !== null) {
      expiresAtMillis = createdAtMillis + PAIRING_EXPIRY_MS;
    }
  }

  if (expiresAtMillis === null || nowMillis > expiresAtMillis) {
    return {
      ok: false,
      status: 410,
      code: "EXPIRED",
      message: "This pairing code has expired.",
    };
  }

  const parentUid = sanitizeText(record[config.pairingParentUidField], 128);
  if (!parentUid) {
    return {
      ok: false,
      status: 404,
      code: "INVALID_CODE",
      message: "Pairing code is missing parent ownership information.",
    };
  }

  const parentName = sanitizeText(record[config.pairingParentNameField], 80) || null;
  const childLabel = sanitizeText(record[config.pairingChildLabelField], 80) || null;

  return {
    ok: true,
    parentUid,
    parentName,
    childLabel,
    expiresAtMillis,
  };
}

function deriveChildUid(deviceId) {
  const digest = crypto.createHash("sha256").update(deviceId).digest("hex").slice(0, 28);
  return `child_${digest}`;
}

function generateLinkSessionId() {
  return crypto.randomBytes(16).toString("hex");
}

function constantTimeEquals(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function validateBearerToken(authHeader) {
  if (typeof authHeader !== "string") return null;
  const trimmed = authHeader.trim();
  if (!trimmed || trimmed.length > MAX_BEARER_TOKEN_LENGTH) return null;
  const match = BEARER_PREFIX_REGEX.exec(trimmed);
  return match && match[1] ? match[1] : null;
}

function validateUnlinkBody(body) {
  if (body === undefined || body === null) {
    return { ok: true, value: { deviceId: null } };
  }
  if (typeof body !== "object" || Array.isArray(body)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "Request body must be a JSON object.",
    };
  }
  if (body.deviceId === undefined || body.deviceId === null) {
    return { ok: true, value: { deviceId: null } };
  }
  const deviceId = sanitizeText(body.deviceId, 64);
  if (!DEVICE_ID_REGEX.test(deviceId)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "deviceId must be a valid device identifier.",
    };
  }
  return { ok: true, value: { deviceId } };
}

function validateChildTokenClaims(decoded, requestedDeviceId = null) {
  if (!decoded || typeof decoded !== "object") {
    return { ok: false, status: 401, code: "UNAUTHENTICATED", message: "Invalid device session." };
  }
  if (decoded.role !== "child") {
    return { ok: false, status: 403, code: "FORBIDDEN", message: "Only child device tokens may call unlink." };
  }
  const deviceId = typeof decoded.deviceId === "string" ? decoded.deviceId.trim() : "";
  if (!DEVICE_ID_REGEX.test(deviceId) || deviceId !== decoded.deviceId) {
    return { ok: false, status: 403, code: "FORBIDDEN", message: "Token is missing a valid deviceId claim." };
  }
  const parentUid = typeof decoded.parentUid === "string" ? decoded.parentUid : "";
  if (!parentUid || parentUid.length > 128 || sanitizeText(parentUid, 128) !== parentUid) {
    return { ok: false, status: 403, code: "FORBIDDEN", message: "Token is missing a valid parentUid claim." };
  }
  const linkSessionId = typeof decoded.linkSessionId === "string" ? decoded.linkSessionId : "";
  if (!LINK_SESSION_ID_REGEX.test(linkSessionId)) {
    return { ok: false, status: 403, code: "FORBIDDEN", message: "Token is missing a valid linkSessionId claim." };
  }
  const uid = typeof decoded.uid === "string" ? decoded.uid : "";
  if (!uid || !constantTimeEquals(uid, deriveChildUid(deviceId))) {
    return { ok: false, status: 403, code: "FORBIDDEN", message: "Token UID does not match claimed deviceId." };
  }
  if (requestedDeviceId !== null && !constantTimeEquals(requestedDeviceId, deviceId)) {
    return { ok: false, status: 403, code: "FORBIDDEN", message: "Requested deviceId does not match token." };
  }
  return {
    ok: true,
    value: {
      uid,
      deviceId,
      parentUid,
      linkSessionId,
    },
  };
}

function decideUnlinkAction({ claims, deviceExists, deviceData, sessionExists, sessionData }) {
  const sessionMatches = Boolean(
    sessionExists &&
      sessionData &&
      typeof sessionData === "object" &&
      constantTimeEquals(sessionData.activeSessionId, claims.linkSessionId) &&
      constantTimeEquals(sessionData.parentUid, claims.parentUid)
  );
  const deviceMatchesParent = Boolean(
    deviceExists &&
      deviceData &&
      typeof deviceData === "object" &&
      constantTimeEquals(deviceData.parentUid, claims.parentUid)
  );

  if (deviceExists) {
    if (!deviceMatchesParent || !sessionMatches) {
      return { action: "FORBIDDEN", shouldRevoke: false };
    }
    return { action: "DELETE_BOTH", shouldRevoke: true };
  }

  if (sessionMatches) {
    return { action: "DELETE_SESSION_ONLY", shouldRevoke: true };
  }
  return { action: "NOT_LINKED", shouldRevoke: false };
}

function hashRateLimitKey(prefix, rawValue, salt) {
  const digest = crypto.createHash("sha256").update(`${salt}:${rawValue}`).digest("hex").slice(0, 32);
  return `${prefix}_${digest}`;
}

function evaluateRateLimit(existing, nowMillis, maxAttempts = RATE_LIMIT_MAX_ATTEMPTS, windowMs = RATE_LIMIT_WINDOW_MS) {
  const prevStart = existing && typeof existing.windowStartMillis === "number" ? existing.windowStartMillis : 0;
  const prevCount = existing && typeof existing.count === "number" ? existing.count : 0;

  if (!prevStart || nowMillis - prevStart >= windowMs) {
    return {
      allowed: true,
      nextState: { count: 1, windowStartMillis: nowMillis },
    };
  }

  if (prevCount >= maxAttempts) {
    return {
      allowed: false,
      nextState: { count: prevCount, windowStartMillis: prevStart },
    };
  }

  return {
    allowed: true,
    nextState: { count: prevCount + 1, windowStartMillis: prevStart },
  };
}

function formatLastSeen(nowMillis, serverTimestamp, format) {
  switch (format) {
    case "FIRESTORE_TIMESTAMP":
      return serverTimestamp;
    case "EPOCH_MILLIS":
      return nowMillis;
    case "SHORT_DATE_TIME_STRING":
      return new Intl.DateTimeFormat("en-US", {
        dateStyle: "short",
        timeStyle: "short",
        timeZone: "UTC",
      }).format(new Date(nowMillis));
    case "ISO_8601_STRING":
    default:
      return new Date(nowMillis).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
}

function buildInitialDeviceDocument({
  parentUid,
  pairingChildLabel,
  input,
  existingDevice,
  nowMillis,
  serverTimestamp,
  config,
}) {
  const sameParent = Boolean(existingDevice && existingDevice.parentUid === parentUid);
  const isOnline = input.online === true;
  const wifiConnected = isOnline && input.connectivityType === "WIFI";
  const mobileConnected = isOnline && input.connectivityType === "CELLULAR";

  let networkLabel = config.networkLabelNone;
  if (isOnline) {
    switch (input.connectivityType) {
      case "WIFI":
        networkLabel = config.networkLabelWifi;
        break;
      case "CELLULAR":
        networkLabel = config.networkLabelMobile;
        break;
      case "ETHERNET":
        networkLabel = config.networkLabelEthernet;
        break;
      case "OTHER":
        networkLabel = config.networkLabelOther;
        break;
      default:
        networkLabel = config.networkLabelNone;
        break;
    }
  }

  const existingName = sameParent ? sanitizeText(existingDevice.name, 80) : "";
  const existingChildLabel = sameParent ? sanitizeText(existingDevice.childLabel, 80) : "";
  const resolvedName = existingName || input.deviceName;
  const resolvedChildLabel = pairingChildLabel || existingChildLabel || resolvedName;
  const resolvedBatteryPercent =
    typeof input.batteryPercent === "number" && Number.isInteger(input.batteryPercent)
      ? Math.min(100, Math.max(0, input.batteryPercent))
      : sameParent &&
          typeof existingDevice.batteryPercent === "number" &&
          Number.isInteger(existingDevice.batteryPercent)
        ? Math.min(100, Math.max(0, existingDevice.batteryPercent))
        : 0;

  // Exact 20 required fields from Parent App's `deviceRequiredKeys()` + `isValidDevice()`.
  const doc = {
    parentUid,
    name: resolvedName,
    childLabel: resolvedChildLabel,
    status: isOnline ? config.onlineStatus : config.offlineStatus,
    batteryPercent: resolvedBatteryPercent,
    charging: input.charging === true,
    networkLabel: sanitizeText(networkLabel, 40),
    protectionLabel: "Setup in progress",
    manufacturer: sanitizeText(input.manufacturer, 60) || "Unknown",
    model: sanitizeText(input.model, 60) || "Unknown",
    androidVersion: sanitizeText(input.androidVersion, 40) || "Unknown",
    wifiStatus: sanitizeText(wifiConnected ? config.wifiConnected : config.wifiDisconnected, 80),
    mobileNetwork: sanitizeText(mobileConnected ? config.mobileConnected : config.mobileDisconnected, 80),
    internetStatus: sanitizeText(isOnline ? config.internetOnline : config.internetOffline, 60),
    lastSeenLabel: sanitizeText(
      String(formatLastSeen(nowMillis, serverTimestamp, config.lastSeenFormat)),
      60
    ),
    automaticTrackingEnabled:
      sameParent && typeof existingDevice.automaticTrackingEnabled === "boolean"
        ? existingDevice.automaticTrackingEnabled
        : true,
    trackingIntervalMinutes:
      sameParent &&
      typeof existingDevice.trackingIntervalMinutes === "number" &&
      Number.isInteger(existingDevice.trackingIntervalMinutes) &&
      existingDevice.trackingIntervalMinutes >= 1 &&
      existingDevice.trackingIntervalMinutes <= 1440
        ? existingDevice.trackingIntervalMinutes
        : 15,
    unreadAlertCount:
      sameParent &&
      typeof existingDevice.unreadAlertCount === "number" &&
      Number.isInteger(existingDevice.unreadAlertCount) &&
      existingDevice.unreadAlertCount >= 0 &&
      existingDevice.unreadAlertCount <= 10000
        ? existingDevice.unreadAlertCount
        : 0,
    createdAt: sameParent && existingDevice.createdAt ? existingDevice.createdAt : serverTimestamp,
    updatedAt: serverTimestamp,
  };

  if (config.lastSeenFormat === "FIRESTORE_TIMESTAMP") {
    doc.lastSeenLabel = serverTimestamp;
  }

  return doc;
}

function extractClientIp(req) {
  // Prefer req.ip populated by Cloud Functions / Google's frontend proxy so callers cannot spoof
  // a leading X-Forwarded-For entry to evade IP rate limiting.
  const directIp = sanitizeText(req && req.ip, 64);
  if (directIp) return directIp;
  const forwarded = req && req.headers ? req.headers["x-forwarded-for"] : null;
  if (typeof forwarded === "string" && forwarded.trim().length > 0) {
    const parts = forwarded.split(",").map((part) => sanitizeText(part, 64)).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1];
  }
  return "unknown";
}

module.exports = {
  PROJECT_ID,
  DATABASE_ID,
  COLLECTION_PAIRING_CODES,
  COLLECTION_DEVICES,
  COLLECTION_PARENTS,
  COLLECTION_RATE_LIMITS,
  COLLECTION_CHILD_SESSIONS,
  PAIRING_EXPIRY_MINUTES,
  PAIRING_EXPIRY_MS,
  RATE_LIMIT_MAX_ATTEMPTS,
  RATE_LIMIT_WINDOW_MS,
  MAX_BODY_BYTES,
  readSchemaConfig,
  sanitizeText,
  validateClaimBody,
  validateBearerToken,
  validateUnlinkBody,
  validateChildTokenClaims,
  decideUnlinkAction,
  extractEpochMillis,
  checkPairingCodeRecord,
  deriveChildUid,
  generateLinkSessionId,
  constantTimeEquals,
  hashRateLimitKey,
  evaluateRateLimit,
  formatLastSeen,
  buildInitialDeviceDocument,
  extractClientIp,
};
