"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const { createPairingHandlers } = require("./handlers");
const { createPairingHttpServer } = require("./server");
const { createSignalingHandlers } = require("./signaling");
const {
  COLLECTION_CHILD_SESSIONS,
  COLLECTION_DEVICES,
  DATABASE_ID,
  deriveChildUid,
} = require("./validation");

function httpJson(port, { method = "GET", path = "/", token = null, body = null }) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : Buffer.from(JSON.stringify(body), "utf8");
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (payload) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = payload.length;
    }
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, json: text ? JSON.parse(text) : null });
      });
    });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function createFixture() {
  const deviceId = "device_child_001";
  const parentUid = "parent_owner_1";
  const otherParentUid = "parent_other_2";
  const linkSessionId = "0123456789abcdef0123456789abcdef";
  const childUid = deriveChildUid(deviceId);

  const devices = new Map([[deviceId, { parentUid }]]);
  const childSessions = new Map([[deviceId, { activeSessionId: linkSessionId, parentUid }]]);

  const db = {
    collection(name) {
      const map = name === COLLECTION_DEVICES ? devices : childSessions;
      return {
        doc(id) {
          return {
            async get() {
              const data = map.get(id);
              return { exists: Boolean(data), data: () => (data ? { ...data } : undefined) };
            },
          };
        },
      };
    },
  };

  const tokens = new Map([
    ["parent_tok", { uid: parentUid }],
    ["other_parent_tok", { uid: otherParentUid }],
    ["child_tok", { uid: childUid, role: "child", deviceId, parentUid, linkSessionId }],
    ["stale_child_tok", { uid: childUid, role: "child", deviceId, parentUid, linkSessionId: "ffffffffffffffffffffffffffffffff" }],
  ]);

  const authClient = {
    async verifyIdToken(tok) {
      const data = tokens.get(tok);
      if (!data) throw new Error("invalid");
      return data;
    },
  };

  const signalingHandlers = createSignalingHandlers({
    getDb: () => db,
    getAuthClient: () => authClient,
    databaseId: DATABASE_ID,
  });

  const server = createPairingHttpServer({
    handlers: createPairingHandlers({ getDb: () => db, getAuthClient: () => authClient, FieldValue: {}, logger: { warn() {}, error() {} } }),
    signalingHandlers,
  });

  return { server, deviceId };
}

test("WebRTC signaling enforces explicit consent, blocks unauthorized access, exchanges SDP/ICE, and wipes on reject/stop", async () => {
  const { server, deviceId } = createFixture();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    // /health advertises signaling enabled
    const health = await httpJson(port, { path: "/health" });
    assert.equal(health.status, 200);
    assert.equal(health.json.signaling, "enabled");

    // Cross-parent and child cannot initiate requests
    assert.equal(
      (await httpJson(port, { method: "POST", path: "/webrtc/session/request", token: "other_parent_tok", body: { deviceId } })).status,
      403
    );
    assert.equal(
      (await httpJson(port, { method: "POST", path: "/webrtc/session/request", token: "child_tok", body: { deviceId } })).status,
      403
    );
    assert.equal(
      (await httpJson(port, { path: `/webrtc/session/poll?deviceId=${deviceId}`, token: "stale_child_tok" })).status,
      403
    );

    // Parent requests live session
    const reqRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, parentName: "Mom", cameraEnabled: true, audioEnabled: true, cameraLens: "FRONT" },
    });
    assert.equal(reqRes.status, 200);
    const sessionId = reqRes.json.session.sessionId;
    assert.equal(reqRes.json.session.phase, "REQUESTING");
    assert.equal(reqRes.json.session.consentApproved, false);

    // Child cannot send SDP answer or ICE before approving consent
    const blockedAnswer = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/answer",
      token: "child_tok",
      body: { deviceId, sessionId, type: "answer", sdp: "v=0 answer" },
    });
    assert.equal(blockedAnswer.status, 403);
    assert.equal(blockedAnswer.json.code, "CONSENT_REQUIRED");

    const blockedIce = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/ice",
      token: "child_tok",
      body: { deviceId, sessionId, candidate: { sdpMid: "0", sdpMLineIndex: 0, sdp: "candidate:1" } },
    });
    assert.equal(blockedIce.status, 403);

    // Parent sends offer + ICE while awaiting consent
    assert.equal(
      (await httpJson(port, {
        method: "POST",
        path: "/webrtc/session/offer",
        token: "parent_tok",
        body: { deviceId, sessionId, type: "offer", sdp: "v=0 offer" },
      })).status,
      200
    );
    assert.equal(
      (await httpJson(port, {
        method: "POST",
        path: "/webrtc/session/ice",
        token: "parent_tok",
        body: { deviceId, sessionId, candidate: { sdpMid: "0", sdpMLineIndex: 0, sdp: "candidate:parent1" } },
      })).status,
      200
    );

    // Child approves consent
    const approveRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/respond",
      token: "child_tok",
      body: { deviceId, sessionId, action: "APPROVE" },
    });
    assert.equal(approveRes.status, 200);
    assert.equal(approveRes.json.session.consentApproved, true);
    assert.equal(approveRes.json.session.phase, "CONNECTING");
    assert.equal(approveRes.json.session.offer.sdp, "v=0 offer");
    assert.equal(approveRes.json.session.remoteCandidates.length, 1);

    // Child sends answer + ICE
    assert.equal(
      (await httpJson(port, {
        method: "POST",
        path: "/webrtc/session/answer",
        token: "child_tok",
        body: { deviceId, sessionId, type: "answer", sdp: "v=0 answer" },
      })).status,
      200
    );
    assert.equal(
      (await httpJson(port, {
        method: "POST",
        path: "/webrtc/session/ice",
        token: "child_tok",
        body: { deviceId, sessionId, candidate: { sdpMid: "0", sdpMLineIndex: 0, sdp: "candidate:child1" } },
      })).status,
      200
    );

    // Parent polls and receives answer + child ICE
    const parentPoll = await httpJson(port, {
      path: `/webrtc/session/poll?deviceId=${deviceId}&sessionId=${sessionId}&sinceIce=0`,
      token: "parent_tok",
    });
    assert.equal(parentPoll.status, 200);
    assert.equal(parentPoll.json.session.phase, "CONNECTED");
    assert.equal(parentPoll.json.session.answer.sdp, "v=0 answer");
    assert.equal(parentPoll.json.session.remoteCandidates[0].sdp, "candidate:child1");

    // Child stops -> wipes SDP/ICE immediately
    const stopRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/stop",
      token: "child_tok",
      body: { deviceId, sessionId },
    });
    assert.equal(stopRes.status, 200);

    const afterStop = await httpJson(port, {
      path: `/webrtc/session/poll?deviceId=${deviceId}&sessionId=${sessionId}`,
      token: "parent_tok",
    });
    assert.equal(afterStop.json.session.phase, "ENDED");
    assert.equal(afterStop.json.session.offer, null);
    assert.equal(afterStop.json.session.answer, null);
    assert.equal(afterStop.json.session.remoteCandidates.length, 0);

    // Second request rejected by child -> wiped immediately
    const req2 = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, cameraEnabled: false, audioEnabled: true },
    });
    const rejectRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/respond",
      token: "child_tok",
      body: { deviceId, sessionId: req2.json.session.sessionId, action: "REJECT" },
    });
    assert.equal(rejectRes.status, 200);
    assert.equal(rejectRes.json.session.phase, "ENDED");
    assert.equal(rejectRes.json.session.endedReason, "CHILD_REJECTED");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("WebRTC signaling normalizes multiline SDP CRLF endings and rejects null or non-v=0 SDP", async () => {
  const { server, deviceId } = createFixture();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const reqRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, cameraEnabled: true, audioEnabled: false },
    });
    assert.equal(reqRes.status, 200);
    const sessionId = reqRes.json.session.sessionId;

    for (const badSdp of [null, "", "   ", "null", "o=- 1 2 IN IP4 127.0.0.1\nm=video 9 RTP/AVP 96"]) {
      const badOffer = await httpJson(port, {
        method: "POST",
        path: "/webrtc/session/offer",
        token: "parent_tok",
        body: { deviceId, sessionId, type: "offer", sdp: badSdp },
      });
      assert.equal(badOffer.status, 400);
    }

    const lfOffer = "v=0\no=- 1 2 IN IP4 127.0.0.1\ns=-\nt=0 0\nm=video 9 RTP/AVP 96";
    const expectedOffer = `${lfOffer.replace(/\n/g, "\r\n")}\r\n`;
    const okOffer = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/offer",
      token: "parent_tok",
      body: { deviceId, sessionId, type: "offer", sdp: lfOffer },
    });
    assert.equal(okOffer.status, 200);
    assert.equal(okOffer.json.session.offer.sdp, expectedOffer);

    const approveRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/respond",
      token: "child_tok",
      body: { deviceId, sessionId, action: "APPROVE" },
    });
    assert.equal(approveRes.status, 200);
    assert.equal(approveRes.json.session.offer.sdp, expectedOffer);

    const badAnswer = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/answer",
      token: "child_tok",
      body: { deviceId, sessionId, type: "answer", sdp: "null" },
    });
    assert.equal(badAnswer.status, 400);

    const escapedAnswer = "v=0\\r\\no=- 3 2 IN IP4 127.0.0.1\\r\\ns=-\\r\\nt=0 0\\r\\nm=video 9 RTP/AVP 96";
    const expectedAnswer = "v=0\r\no=- 3 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 RTP/AVP 96\r\n";
    const okAnswer = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/answer",
      token: "child_tok",
      body: { deviceId, sessionId, type: "answer", sdp: escapedAnswer },
    });
    assert.equal(okAnswer.status, 200);
    assert.equal(okAnswer.json.session.answer.sdp, expectedAnswer);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /webrtc/session/camera preserves active SDP/ICE, enforces auth/consent, and is idempotent", async () => {
  const { server, deviceId } = createFixture();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const reqRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, cameraEnabled: true, audioEnabled: true, cameraLens: "FRONT" },
    });
    const sessionId = reqRes.json.session.sessionId;
    const offerSdp = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 RTP/AVP 96\r\n";
    const answerSdp = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=video 9 RTP/AVP 96\r\n";

    await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/offer",
      token: "parent_tok",
      body: { deviceId, sessionId, type: "offer", sdp: offerSdp },
    });
    await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/ice",
      token: "parent_tok",
      body: { deviceId, sessionId, candidate: { sdpMid: "0", sdpMLineIndex: 0, sdp: "candidate:p1" } },
    });

    // Unapproved child cannot mutate lens
    const unapproved = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "child_tok",
      body: { deviceId, sessionId, cameraLens: "REAR" },
    });
    assert.equal(unapproved.status, 403);
    assert.equal(unapproved.json.code, "CONSENT_REQUIRED");

    // Unauthorized parent blocked
    const otherParent = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "other_parent_tok",
      body: { deviceId, sessionId, cameraLens: "REAR" },
    });
    assert.equal(otherParent.status, 403);

    // Invalid lens rejected
    const badLens = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "parent_tok",
      body: { deviceId, sessionId, cameraLens: "ULTRAWIDE" },
    });
    assert.equal(badLens.status, 400);

    // Child approves and answers
    await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/respond",
      token: "child_tok",
      body: { deviceId, sessionId, action: "APPROVE" },
    });
    await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/answer",
      token: "child_tok",
      body: { deviceId, sessionId, type: "answer", sdp: answerSdp },
    });

    // Parent switches FRONT -> REAR without wiping SDP, ICE, consent, or CONNECTED phase
    const switchRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "parent_tok",
      body: { deviceId, sessionId, cameraLens: "REAR" },
    });
    assert.equal(switchRes.status, 200);
    assert.equal(switchRes.json.ok, true);
    assert.equal(switchRes.json.changed, true);
    assert.equal(switchRes.json.session.cameraLens, "REAR");
    assert.equal(switchRes.json.session.phase, "CONNECTED");
    assert.equal(switchRes.json.session.consentApproved, true);
    assert.equal(switchRes.json.session.offer.sdp, offerSdp);
    assert.equal(switchRes.json.session.answer.sdp, answerSdp);
    assert.ok(switchRes.json.session.cameraLensUpdatedAtMs > 0);

    // Repeated REAR request is idempotent no-op
    const noopRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "parent_tok",
      body: { deviceId, sessionId, cameraLens: "REAR" },
    });
    assert.equal(noopRes.status, 200);
    assert.equal(noopRes.json.changed, false);

    // Child sees REAR + preserved parent ICE on poll
    const childPoll = await httpJson(port, {
      path: `/webrtc/session/poll?deviceId=${deviceId}&sessionId=${sessionId}&sinceIce=0`,
      token: "child_tok",
    });
    assert.equal(childPoll.json.session.cameraLens, "REAR");
    assert.equal(childPoll.json.session.remoteCandidates.length, 1);
    assert.equal(childPoll.json.session.remoteCandidates[0].sdp, "candidate:p1");

    // Approved child can confirm local switch back to FRONT
    const childConfirm = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "child_tok",
      body: { deviceId, sessionId, cameraLens: "FRONT" },
    });
    assert.equal(childConfirm.status, 200);
    assert.equal(childConfirm.json.changed, true);
    assert.equal(childConfirm.json.session.cameraLens, "FRONT");

    // Stop session -> subsequent camera switch returns 404
    await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/stop",
      token: "child_tok",
      body: { deviceId, sessionId },
    });
    const afterStop = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/camera",
      token: "parent_tok",
      body: { deviceId, sessionId, cameraLens: "REAR" },
    });
    assert.equal(afterStop.status, 404);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /webrtc/device/push-token registers FCM token securely and sends request/cancel pushes", async () => {
  const deviceId = "device_child_fcm";
  const parentUid = "parent_owner_fcm";
  const linkSessionId = "abcdef0123456789abcdef0123456789";
  const childUid = deriveChildUid(deviceId);
  const devices = new Map([[deviceId, { parentUid }]]);
  const childSessions = new Map([[deviceId, { activeSessionId: linkSessionId, parentUid }]]);
  const sentMessages = [];
  let failNextWithDeadToken = false;

  const db = {
    collection(name) {
      const map = name === COLLECTION_DEVICES ? devices : childSessions;
      return {
        doc(id) {
          return {
            async get() {
              const data = map.get(id);
              return { exists: Boolean(data), data: () => (data ? { ...data } : undefined) };
            },
            async set(values, opts) {
              const prev = map.get(id) || {};
              map.set(id, opts && opts.merge ? { ...prev, ...values } : { ...values });
            },
          };
        },
      };
    },
  };

  const tokens = new Map([
    ["parent_tok", { uid: parentUid }],
    ["child_tok", { uid: childUid, role: "child", deviceId, parentUid, linkSessionId }],
  ]);
  const authClient = {
    async verifyIdToken(tok) {
      const data = tokens.get(tok);
      if (!data) throw new Error("invalid");
      return data;
    },
  };
  const messagingClient = {
    async send(msg) {
      if (failNextWithDeadToken) {
        failNextWithDeadToken = false;
        const err = new Error("not registered");
        err.code = "messaging/registration-token-not-registered";
        throw err;
      }
      sentMessages.push(msg);
      return "msg-1";
    },
  };

  const server = createPairingHttpServer({
    handlers: createPairingHandlers({ getDb: () => db, getAuthClient: () => authClient, FieldValue: {}, logger: { warn() {}, error() {} } }),
    signalingHandlers: createSignalingHandlers({
      getDb: () => db,
      getAuthClient: () => authClient,
      getMessagingClient: () => messagingClient,
      databaseId: DATABASE_ID,
    }),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    // Parent cannot register child push token
    assert.equal(
      (await httpJson(port, {
        method: "POST",
        path: "/webrtc/device/push-token",
        token: "parent_tok",
        body: { deviceId, fcmToken: "fcm_valid_token_1234567890" },
      })).status,
      403
    );

    // Bad token rejected
    assert.equal(
      (await httpJson(port, {
        method: "POST",
        path: "/webrtc/device/push-token",
        token: "child_tok",
        body: { deviceId, fcmToken: "short" },
      })).status,
      400
    );

    // Child registers valid FCM token
    const regRes = await httpJson(port, {
      method: "POST",
      path: "/webrtc/device/push-token",
      token: "child_tok",
      body: { deviceId, fcmToken: "fcm_valid_token_1234567890" },
    });
    assert.equal(regRes.status, 200);
    assert.equal(regRes.json.registered, true);
    assert.equal(childSessions.get(deviceId).fcmToken, "fcm_valid_token_1234567890");

    // Parent requests session -> high-priority LIVE_CAMERA_REQUEST data push sent (no SDP/tokens)
    const req1 = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, parentName: "Dad", cameraEnabled: true, audioEnabled: false },
    });
    assert.equal(req1.status, 200);
    assert.equal(sentMessages.length, 1);
    assert.equal(sentMessages[0].android.priority, "high");
    assert.equal(sentMessages[0].data.type, "LIVE_CAMERA_REQUEST");
    assert.equal(sentMessages[0].data.sessionId, req1.json.session.sessionId);
    assert.equal(sentMessages[0].data.cameraEnabled, "true");
    assert.equal(sentMessages[0].data.audioEnabled, "false");
    assert.equal(sentMessages[0].data.offer, undefined);

    // Replacing session sends CANCEL for old + REQUEST for new
    const req2 = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, parentName: "Dad", cameraEnabled: true, audioEnabled: true },
    });
    assert.equal(sentMessages.length, 3);
    assert.equal(sentMessages[1].data.type, "LIVE_CAMERA_CANCEL");
    assert.equal(sentMessages[1].data.reason, "REPLACED");
    assert.equal(sentMessages[2].data.type, "LIVE_CAMERA_REQUEST");
    assert.equal(sentMessages[2].data.sessionId, req2.json.session.sessionId);

    // Reject sends CANCEL push
    await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/respond",
      token: "child_tok",
      body: { deviceId, sessionId: req2.json.session.sessionId, action: "REJECT" },
    });
    assert.equal(sentMessages.length, 4);
    assert.equal(sentMessages[3].data.type, "LIVE_CAMERA_CANCEL");
    assert.equal(sentMessages[3].data.reason, "CHILD_REJECTED");

    // Dead FCM token is automatically cleared without failing request HTTP 200
    failNextWithDeadToken = true;
    const req3 = await httpJson(port, {
      method: "POST",
      path: "/webrtc/session/request",
      token: "parent_tok",
      body: { deviceId, cameraEnabled: true, audioEnabled: true },
    });
    assert.equal(req3.status, 200);
    assert.equal(childSessions.get(deviceId).fcmToken, null);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
