"use strict";

const fs = require("node:fs");
const http = require("node:http");
const { URL } = require("node:url");

const { createPairingHandlers } = require("./handlers");
const { MAX_SIGNALING_BODY_BYTES, createSignalingHandlers } = require("./signaling");
const { DATABASE_ID, MAX_BODY_BYTES, PROJECT_ID, readSchemaConfig } = require("./validation");

function createJsonLogger() {
  return {
    warn(message, meta) {
      console.warn(JSON.stringify({ level: "warn", message, ...(meta || {}) }));
    },
    error(message, meta) {
      console.error(JSON.stringify({ level: "error", message, ...(meta || {}) }));
    },
  };
}

function loadServiceAccountFromEnv(env = process.env) {
  let rawJson = typeof env.FIREBASE_SERVICE_ACCOUNT_JSON === "string"
    ? env.FIREBASE_SERVICE_ACCOUNT_JSON.trim()
    : "";

  if (!rawJson && typeof env.GOOGLE_APPLICATION_CREDENTIALS === "string") {
    const filePath = env.GOOGLE_APPLICATION_CREDENTIALS.trim();
    if (filePath) {
      if (!fs.existsSync(filePath)) {
        throw new Error("GOOGLE_APPLICATION_CREDENTIALS file does not exist.");
      }
      rawJson = fs.readFileSync(filePath, "utf8").trim();
    }
  }

  if (!rawJson) {
    throw new Error(
      "Missing Firebase Admin credentials. Set FIREBASE_SERVICE_ACCOUNT_JSON or GOOGLE_APPLICATION_CREDENTIALS in your Render server environment."
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON.");
  }

  if (
    !parsed ||
    typeof parsed !== "object" ||
    typeof parsed.project_id !== "string" ||
    typeof parsed.client_email !== "string" ||
    typeof parsed.private_key !== "string" ||
    !parsed.private_key.includes("PRIVATE KEY")
  ) {
    throw new Error("Service account JSON is missing required fields (project_id, client_email, private_key).");
  }

  const expectedProjectId =
    (typeof env.FIREBASE_PROJECT_ID === "string" && env.FIREBASE_PROJECT_ID.trim()) || PROJECT_ID;
  if (parsed.project_id !== expectedProjectId) {
    throw new Error(
      `Service account project_id (${parsed.project_id}) does not match expected project (${expectedProjectId}).`
    );
  }

  return parsed;
}

function createResponseAdapter(nodeRes) {
  const headers = new Map([
    ["Content-Type", "application/json; charset=utf-8"],
    ["Cache-Control", "no-store"],
    ["X-Content-Type-Options", "nosniff"],
    ["X-Frame-Options", "DENY"],
    ["Referrer-Policy", "no-referrer"],
  ]);
  let statusCode = 200;

  return {
    set(name, value) {
      headers.set(name, String(value));
      return this;
    },
    status(code) {
      statusCode = code;
      return this;
    },
    json(payload) {
      if (nodeRes.writableEnded) return;
      const body = JSON.stringify(payload);
      headers.set("Content-Type", "application/json; charset=utf-8");
      headers.set("Content-Length", String(Buffer.byteLength(body, "utf8")));
      nodeRes.writeHead(statusCode, Object.fromEntries(headers.entries()));
      nodeRes.end(body);
    },
  };
}

function resolveClientIpForServer(nodeReq, env = process.env) {
  const trustProxyRaw = Number.parseInt(String(env.TRUST_PROXY_HOPS ?? "1"), 10);
  const trustProxyHops = Number.isInteger(trustProxyRaw) && trustProxyRaw >= 0 ? trustProxyRaw : 1;
  const forwarded = nodeReq.headers && nodeReq.headers["x-forwarded-for"];
  if (trustProxyHops > 0 && typeof forwarded === "string" && forwarded.trim().length > 0) {
    const parts = forwarded
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      const idx = Math.max(0, parts.length - trustProxyHops);
      return parts[idx];
    }
  }
  return (nodeReq.socket && nodeReq.socket.remoteAddress) || "unknown";
}

function readBoundedJsonBody(nodeReq, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = nodeReq.headers && nodeReq.headers["content-length"];
    if (contentLengthHeader !== undefined) {
      const parsedLength = Number.parseInt(String(contentLengthHeader), 10);
      if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
        nodeReq.resume();
        const err = new Error("Request body exceeds size limit.");
        err.code = "PAYLOAD_TOO_LARGE";
        reject(err);
        return;
      }
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    nodeReq.on("data", (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        settled = true;
        nodeReq.resume();
        const err = new Error("Request body exceeds size limit.");
        err.code = "PAYLOAD_TOO_LARGE";
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    nodeReq.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });

    nodeReq.on("end", () => {
      if (settled) return;
      settled = true;
      const rawBody = Buffer.concat(chunks);
      if (rawBody.length === 0) {
        resolve({ rawBody, body: {} });
        return;
      }
      try {
        const body = JSON.parse(rawBody.toString("utf8"));
        resolve({ rawBody, body });
      } catch {
        const err = new Error("Request body must be valid JSON.");
        err.code = "INVALID_JSON";
        reject(err);
      }
    });
  });
}

function createPairingHttpServer({
  handlers,
  signalingHandlers = null,
  config = readSchemaConfig(process.env),
  env = process.env,
}) {
  const server = http.createServer(async (nodeReq, nodeRes) => {
    const res = createResponseAdapter(nodeRes);
    let parsedUrl;
    let pathname = "/";
    try {
      parsedUrl = new URL(nodeReq.url || "/", "http://localhost");
      pathname = parsedUrl.pathname;
    } catch {
      res.status(400).json({ code: "INVALID_REQUEST", message: "Invalid request URL." });
      return;
    }

    if (pathname === "/health") {
      if (nodeReq.method !== "GET" && nodeReq.method !== "HEAD") {
        res.status(405).json({ code: "METHOD_NOT_ALLOWED", message: "Only GET requests are allowed." });
        return;
      }
      res.status(200).json({
        status: "ok",
        service: "mydreamchild-pairing",
        projectId: PROJECT_ID,
        databaseId: config.databaseId || DATABASE_ID,
        signaling: signalingHandlers ? "enabled" : "disabled",
      });
      return;
    }

    if (pathname === "/webrtc/session/poll" && signalingHandlers) {
      if (nodeReq.method !== "GET") {
        res.status(405).json({ code: "METHOD_NOT_ALLOWED", message: "Only GET requests are allowed." });
        return;
      }
      const query = Object.fromEntries(parsedUrl.searchParams.entries());
      try {
        await signalingHandlers.handlePoll(
          {
            method: nodeReq.method,
            headers: nodeReq.headers,
            ip: resolveClientIpForServer(nodeReq, env),
            query,
          },
          res
        );
      } catch {
        if (!nodeRes.writableEnded) {
          res.status(500).json({ code: "INTERNAL_ERROR", message: "Unexpected server error." });
        }
      }
      return;
    }

    let routeHandler = null;
    let bodyLimit = MAX_BODY_BYTES;
    if (pathname === "/claimPairingCode") {
      routeHandler = handlers.handleClaimPairingCode;
    } else if (pathname === "/unlinkDevice") {
      routeHandler = handlers.handleUnlinkDevice;
    } else if (signalingHandlers) {
      bodyLimit = MAX_SIGNALING_BODY_BYTES;
      switch (pathname) {
        case "/webrtc/session/request":
          routeHandler = signalingHandlers.handleRequest;
          break;
        case "/webrtc/session/respond":
          routeHandler = signalingHandlers.handleRespond;
          break;
        case "/webrtc/session/offer":
          routeHandler = signalingHandlers.handleOffer;
          break;
        case "/webrtc/session/answer":
          routeHandler = signalingHandlers.handleAnswer;
          break;
        case "/webrtc/session/ice":
          routeHandler = signalingHandlers.handleIce;
          break;
        case "/webrtc/session/camera":
          routeHandler = signalingHandlers.handleCamera;
          break;
        case "/webrtc/device/push-token":
          routeHandler = signalingHandlers.handleRegisterPushToken;
          break;
        case "/webrtc/session/stop":
          routeHandler = signalingHandlers.handleStop;
          break;
        default:
          break;
      }
    }

    if (!routeHandler) {
      res.status(404).json({ code: "NOT_FOUND", message: "Endpoint not found." });
      return;
    }

    if (nodeReq.method !== "POST") {
      res.status(405).json({ code: "METHOD_NOT_ALLOWED", message: "Only POST requests are allowed." });
      return;
    }

    const contentType = String((nodeReq.headers && nodeReq.headers["content-type"]) || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      res.status(415).json({ code: "UNSUPPORTED_MEDIA_TYPE", message: "Content-Type must be application/json." });
      return;
    }

    let parsedBody;
    try {
      parsedBody = await readBoundedJsonBody(nodeReq, bodyLimit);
    } catch (bodyErr) {
      if (bodyErr && bodyErr.code === "PAYLOAD_TOO_LARGE") {
        res.set("Connection", "close");
        res.status(413).json({ code: "PAYLOAD_TOO_LARGE", message: "Request body exceeds size limit." });
        return;
      }
      res.status(400).json({ code: "INVALID_REQUEST", message: "Request body must be valid JSON." });
      return;
    }

    const req = {
      method: nodeReq.method,
      headers: nodeReq.headers,
      ip: resolveClientIpForServer(nodeReq, env),
      rawBody: parsedBody.rawBody,
      body: parsedBody.body,
    };

    try {
      await routeHandler(req, res);
    } catch {
      if (!nodeRes.writableEnded) {
        res.status(500).json({ code: "INTERNAL_ERROR", message: "Unexpected server error." });
      }
    }
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

function startServer() {
  const { cert, getApps, initializeApp } = require("firebase-admin/app");
  const { getAuth } = require("firebase-admin/auth");
  const { FieldValue, getFirestore } = require("firebase-admin/firestore");
  const { getMessaging } = require("firebase-admin/messaging");

  const logger = createJsonLogger();
  const serviceAccount = loadServiceAccountFromEnv(process.env);
  const existing = getApps();
  const firebaseApp = existing.length > 0
    ? existing[0]
    : initializeApp({
        credential: cert(serviceAccount),
        projectId: serviceAccount.project_id,
      });

  const config = readSchemaConfig(process.env);
  const handlers = createPairingHandlers({
    getDb: (databaseId) => getFirestore(firebaseApp, databaseId),
    getAuthClient: () => getAuth(firebaseApp),
    FieldValue,
    logger,
  });
  const signalingHandlers = createSignalingHandlers({
    getDb: (databaseId) => getFirestore(firebaseApp, databaseId),
    getAuthClient: () => getAuth(firebaseApp),
    getMessagingClient: () => getMessaging(firebaseApp),
    logger,
    databaseId: config.databaseId || DATABASE_ID,
  });

  const server = createPairingHttpServer({ handlers, signalingHandlers, config, env: process.env });
  const portRaw = Number.parseInt(String(process.env.PORT || "10000"), 10);
  const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw <= 65535 ? portRaw : 10000;

  server.listen(port, "0.0.0.0", () => {
    console.log(
      JSON.stringify({
        level: "info",
        message: "MyDreamChild pairing backend listening",
        port,
        projectId: serviceAccount.project_id,
        databaseId: config.databaseId,
      })
    );
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

if (require.main === module) {
  startServer();
}

module.exports = {
  createPairingHttpServer,
  createResponseAdapter,
  loadServiceAccountFromEnv,
  readBoundedJsonBody,
  resolveClientIpForServer,
};
