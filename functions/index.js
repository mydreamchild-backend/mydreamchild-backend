"use strict";

const { onRequest } = require("firebase-functions/v2/https");
const logger = require("firebase-functions/logger");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { FieldValue, getFirestore } = require("firebase-admin/firestore");

const { createPairingHandlers } = require("./handlers");

const firebaseApp = initializeApp();
const { handleClaimPairingCode, handleUnlinkDevice } = createPairingHandlers({
  getDb: (databaseId) => getFirestore(firebaseApp, databaseId),
  getAuthClient: () => getAuth(firebaseApp),
  FieldValue,
  logger,
});

exports.claimPairingCode = onRequest(
  {
    region: "us-central1",
    // First-time pairing requests come from an unauthenticated Child App before receiving a
    // Custom Token; authorization is enforced inside via the 6-char code, expiry, and rate limits.
    invoker: "public",
    cors: false,
    maxInstances: 10,
    timeoutSeconds: 30,
    memory: "256MiB",
  },
  handleClaimPairingCode
);

exports.unlinkDevice = onRequest(
  {
    region: "us-central1",
    // Cloud Run IAM is public because Android callers authenticate with a Firebase Auth ID token
    // verified strictly inside this handler via `verifyIdToken(token, true)`.
    invoker: "public",
    cors: false,
    maxInstances: 10,
    timeoutSeconds: 30,
    memory: "256MiB",
  },
  handleUnlinkDevice
);
