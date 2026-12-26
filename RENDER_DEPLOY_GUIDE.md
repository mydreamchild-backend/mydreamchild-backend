# MyDreamChild — FREE Firebase Spark Plan + Render Free Web Service Guide

এই গাইডটি ব্যবহার করে আপনি **কোনো টাকা খরচ না করে ($0)** Firebase project **`gen-lang-client-0213029068`**-কে **FREE Spark Plan**-এ রেখেই এবং **Parent App-এর কোনো কোড পরিবর্তন না করেই** নিরাপদ 6-character Pairing, Custom Token Auth এবং Secure Unlink চালু করতে পারবেন।

## নিশ্চিত Firebase তথ্য
- **Project ID:** `gen-lang-client-0213029068`
- **Project Number:** `268815856590`
- **Firestore Database ID:** `ai-studio-android-mydream-16f8c60f-23b4-404b-be0e-08d2285f8d87`
- **Backend Endpoints:**
  - `GET /health`
  - `POST /claimPairingCode`
  - `POST /unlinkDevice`

---

## ধাপ ১ — Firebase Service Account Key তৈরি (নিরাপদভাবে)
1. Firebase Console → **Project Settings** (`gen-lang-client-0213029068`) → **Service accounts** ট্যাব খুলুন।
2. **Generate new private key** ক্লিক করে JSON ফাইলটি ডাউনলোড করুন।
3. **গুরুত্বপূর্ণ নিরাপত্তা নিয়ম:**
   - এই JSON ফাইলটি **কখনো** GitHub-এ push করবেন না।
   - **কখনো** Android APK-এর ভেতরে রাখবেন না।
   - **কখনো** Chat-এ paste করবেন না।
   - এটি **শুধুমাত্র** Render Dashboard-এর **Environment Variables** অথবা **Secret Files**-এ রাখবেন।

---

## ধাপ ২ — Render Free Web Service চালু করা (No Credit Card / $0)
1. https://render.com এ ফ্রি অ্যাকাউন্ট তৈরি করে **New + → Web Service** (অথবা `firebase-backend/render.yaml` Blueprint) সিলেক্ট করুন।
2. সেটিংস দিন:
   - **Root Directory:** `firebase-backend/functions`
   - **Runtime:** `Node` (Node 20)
   - **Instance Type:** `Free`
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
3. **Environment Variables** যোগ করুন:
   - `FIREBASE_PROJECT_ID` = `gen-lang-client-0213029068`
   - `FIRESTORE_DATABASE_ID` = `ai-studio-android-mydream-16f8c60f-23b4-404b-be0e-08d2285f8d87`
   - `TRUST_PROXY_HOPS` = `1`
   - `RATE_LIMIT_SALT` = যেকোনো দীর্ঘ random string (যেমন ৩২+ অক্ষর)
   - `FIREBASE_SERVICE_ACCOUNT_JSON` = ধাপ ১-এ ডাউনলোড করা JSON ফাইলের পুরো কনটেন্ট  
     *(বিকল্প: Render → **Secret Files**-এ `/etc/secrets/firebase-service-account.json` আপলোড করে `GOOGLE_APPLICATION_CREDENTIALS=/etc/secrets/firebase-service-account.json` সেট করুন)*
   - *(ঐচ্ছিক)* Parent App-এ ব্যবহৃত exact `DEVICE_STATUS_*`, `DEVICE_WIFI_*`, `DEVICE_MOBILE_*`, `DEVICE_INTERNET_*`, `DEVICE_NET_*`, `DEVICE_LAST_SEEN_FORMAT` ভ্যালুগুলো `.env.example` দেখে বসাতে পারেন।
4. Deploy শেষ হলে আপনার Render URL পাবেন, যেমন: `https://mydreamchild-pairing.onrender.com`
   - তাহলে আপনার দুইটি endpoint হবে:
     - Claim URL: `https://mydreamchild-pairing.onrender.com/claimPairingCode`
     - Unlink URL: `https://mydreamchild-pairing.onrender.com/unlinkDevice`

### যাচাই করার কমান্ড (Deploy করার পর)
```bash
curl -i "https://<YOUR-RENDER-HOST>/health"

curl -i -X POST "https://<YOUR-RENDER-HOST>/claimPairingCode" \
  -H "Content-Type: application/json" \
  -d '{"code":"000000","deviceId":"smoke-test-1234"}'

curl -i -X POST "https://<YOUR-RENDER-HOST>/unlinkDevice" \
  -H "Content-Type: application/json" \
  -d '{"deviceId":"smoke-test-1234"}'
```
- `/health` → HTTP `200` (`status: "ok"`)
- `/claimPairingCode` (অবৈধ কোড) → HTTP `400` (`INVALID_CODE`)
- `/unlinkDevice` (টোকেন ছাড়া) → HTTP `401` (`UNAUTHENTICATED`)

*(নোট: Render Free Web Service প্রায় ১৫ মিনিট নিষ্ক্রিয় থাকলে sleep হয়ে যায়; প্রথম request-এ জেগে উঠতে ৩০–৬০ সেকেন্ড লাগতে পারে। Child App-এ read timeout এখন ৬৫ সেকেন্ড করা হয়েছে।)*

---

## ধাপ ৩ — Merged Firestore Rules প্রকাশ করা
1. Firebase Console → **Firestore Database** → **`ai-studio-android-mydream-16f8c60f-23b4-404b-be0e-08d2285f8d87`** → **Rules** খুলুন।
2. **`firebase-backend/firestore.rules.merged`** ফাইলের সম্পূর্ণ কনটেন্ট যাচাই করে Publish করুন।
   - Parent App-এর সব অনুমতি (`parents`, `devices`, `pairing_codes`, `sessions`) অক্ষত থাকবে।
   - Child Custom Token শুধু নিজের সক্রিয় `linkSessionId`-এর device telemetry/location ও non-`ENDED` session consent আপডেট করতে পারবে।
   - **কখনো** `allow read, write: if true;` ব্যবহার করবেন না।

---

## ধাপ ৪ — Child App-এ ফাইনাল সংযোগ
Render Deploy এবং Rules Publish হয়ে গেলে শুধু এই তথ্যগুলো দিন (কোনো Secret/Key দেবেন না):
1. আপনার `https://<YOUR-RENDER-HOST>/claimPairingCode` এবং `https://<YOUR-RENDER-HOST>/unlinkDevice` URL।
2. Parent App-এর exact display string মানগুলো (`wifiStatus`, `mobileNetwork`, `internetStatus`, `networkLabel`, `lastSeenLabel` format এবং permissions শুধু `protectionLabel`-এ থাকে কি না)।

তারপর `ParentBackendDefaults.kt`-এ URL/contract এবং `securityRulesVerified = true` বসিয়ে চূড়ান্ত Debug APK তৈরি ও দুই ফোনে বাস্তব Pairing পরীক্ষা করা যাবে।
