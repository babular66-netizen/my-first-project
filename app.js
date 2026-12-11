const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const PAGE_ACCESS_TOKEN = process.env.PAGE_ACCESS_TOKEN;
const GRAPH_API_VERSION = process.env.GRAPH_API_VERSION || "v23.0";
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const APP_PIN = process.env.APP_PIN || "1234";
const FIREBASE_SERVICE_ACCOUNT_JSON = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

const TELEGRAM_USERNAME = "Koko_tun_biz";
const TELEGRAM_HANDLE = `@${TELEGRAM_USERNAME}`;
const TELEGRAM_LINK = `https://t.me/${TELEGRAM_USERNAME}`;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false,
});

const ADMIN_REVIEW_MARKER = "[[ADMIN_REVIEW]]";

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversations (
      id TEXT PRIMARY KEY,
      platform TEXT NOT NULL,
      user_id TEXT NOT NULL,
      user_name TEXT NOT NULL,
      last_message TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      direction TEXT NOT NULL,
      text TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_settings (
      id INTEGER PRIMARY KEY DEFAULT 1,
      auto_reply_enabled BOOLEAN NOT NULL DEFAULT TRUE,
      custom_reply_text TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    INSERT INTO app_settings (id, auto_reply_enabled, custom_reply_text)
    VALUES (1, TRUE, '')
    ON CONFLICT (id) DO NOTHING;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_tokens (
      token TEXT PRIMARY KEY,
      platform TEXT NOT NULL DEFAULT 'android',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      price TEXT NOT NULL DEFAULT '',
      note TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  // Existing customer profile columns + internal Admin handoff status.
  await pool.query(`
    ALTER TABLE conversations
    ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS notes TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS customer_level TEXT NOT NULL DEFAULT 'ပုံမှန်',
    ADD COLUMN IF NOT EXISTS admin_handoff BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS admin_handoff_reason TEXT NOT NULL DEFAULT '';
  `);
}

async function getAppSettings() {
  const res = await pool.query(
    `SELECT auto_reply_enabled, custom_reply_text FROM app_settings WHERE id = 1`
  );
  if (!res.rows.length) {
    return { autoReplyEnabled: true, customReplyText: "" };
  }
  return {
    autoReplyEnabled: Boolean(res.rows[0].auto_reply_enabled),
    customReplyText: String(res.rows[0].custom_reply_text || ""),
  };
}

async function isAdminHandoffActive(senderId, platform = "messenger") {
  const result = await pool.query(
    `SELECT admin_handoff FROM conversations WHERE id = $1`,
    [`${platform}:${senderId}`]
  );
  return Boolean(result.rows[0]?.admin_handoff);
}

async function setAdminHandoff(senderId, active, reason = "", platform = "messenger") {
  await pool.query(
    `UPDATE conversations
     SET admin_handoff = $1, admin_handoff_reason = $2
     WHERE id = $3`,
    [Boolean(active), active ? String(reason || "AI က Admin စစ်ဆေးရန် လွှဲထားသည်") : "", `${platform}:${senderId}`]
  );
}

// =====================================
// MESSENGER CUSTOMER PROFILE NAME
// =====================================

async function getMessengerUserName(senderId) {
  if (!PAGE_ACCESS_TOKEN) return null;

  try {
    const url = new URL(
      `https://graph.facebook.com/${GRAPH_API_VERSION}/${encodeURIComponent(senderId)}`
    );
    url.searchParams.set("fields", "first_name,last_name");
    url.searchParams.set("access_token", PAGE_ACCESS_TOKEN);

    const response = await fetch(url);
    const data = await response.json();

    if (!response.ok) {
      console.warn("Messenger profile lookup unavailable:", data.error?.message || response.status);
      return null;
    }

    const fullName = [data.first_name, data.last_name].filter(Boolean).join(" ").trim();
    return fullName || null;
  } catch (err) {
    console.error("Messenger profile lookup error:", err.message);
    return null;
  }
}

async function refreshOldMessengerNames() {
  try {
    const result = await pool.query(`
      SELECT user_id
      FROM conversations
      WHERE platform = 'messenger'
        AND user_name LIKE 'MESSENGER User (%'
      ORDER BY updated_at DESC
      LIMIT 20
    `);

    console.log(`Checking ${result.rows.length} old Messenger customer(s)...`);

    for (const row of result.rows) {
      const fullName = await getMessengerUserName(row.user_id);
      if (fullName) {
        await pool.query(
          `UPDATE conversations SET user_name = $1 WHERE id = $2`,
          [fullName, `messenger:${row.user_id}`]
        );
        console.log(`Updated Messenger customer name: ${fullName}`);
      }
    }
  } catch (err) {
    console.error("Refresh old Messenger names error:", err.message);
  }
}

// =====================================
// FCM HTTP v1 PUSH NOTIFICATIONS
// =====================================

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

let cachedFcmAuth = null;
let cachedFcmExpiry = 0;

async function getFcmAccessToken() {
  if (!FIREBASE_SERVICE_ACCOUNT_JSON) {
    console.log("FCM Warning: FIREBASE_SERVICE_ACCOUNT_JSON is missing");
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  if (cachedFcmAuth && now < cachedFcmExpiry - 60) return cachedFcmAuth;

  const sa = JSON.parse(FIREBASE_SERVICE_ACCOUNT_JSON);
  if (!sa.client_email || !sa.private_key || !sa.project_id) {
    throw new Error("Firebase service account JSON is missing required fields");
  }

  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = base64UrlEncode(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: sa.token_uri || "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  }));

  const signInput = `${header}.${claim}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signInput);
  const signature = base64UrlEncode(signer.sign(sa.private_key));
  const jwt = `${signInput}.${signature}`;

  const tokenRes = await fetch(sa.token_uri || "https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt,
    }),
  });

  const tokenJson = await tokenRes.json();
  if (!tokenRes.ok || !tokenJson.access_token) {
    throw new Error("FCM token error: " + JSON.stringify(tokenJson));
  }

  cachedFcmAuth = { accessToken: tokenJson.access_token, projectId: sa.project_id };
  cachedFcmExpiry = now + (tokenJson.expires_in || 3600);
  return cachedFcmAuth;
}

async function sendPushToAllDevices({ title, body, data = {} }) {
  try {
    if (!FIREBASE_SERVICE_ACCOUNT_JSON) return;

    const tokensRes = await pool.query(`SELECT token FROM device_tokens`);
    console.log(`Sending push to ${tokensRes.rows.length} device(s)...`);
    if (!tokensRes.rows.length) return;

    const auth = await getFcmAccessToken();
    if (!auth?.projectId || !auth?.accessToken) return;

    const url = `https://fcm.googleapis.com/v1/projects/${auth.projectId}/messages:send`;
    const stringData = Object.fromEntries(
      Object.entries(data).map(([k, v]) => [String(k), String(v ?? "")])
    );

    for (const row of tokensRes.rows) {
      const fcmRes = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${auth.accessToken}`,
        },
        body: JSON.stringify({
          message: {
            token: row.token,
            notification: { title, body },
            data: stringData,
            android: { priority: "high", notification: { sound: "default" } },
          },
        }),
      });

      if (!fcmRes.ok) {
        const errText = await fcmRes.text();
        console.error("FCM send failed:", errText);
        if (
          errText.includes("UNREGISTERED") ||
          errText.includes("registration-token-not-registered")
        ) {
          await pool.query(`DELETE FROM device_tokens WHERE token = $1`, [row.token]);
        }
      } else {
        console.log("FCM push sent successfully!");
      }
    }
  } catch (err) {
    console.error("Push notification error:", err);
  }
}

// =====================================
// MESSAGE STORAGE
// =====================================

async function saveMessage({ platform, userId, userName, direction, text }) {
  const key = `${platform}:${userId}`;
  const displayName = userName || `${platform.toUpperCase()} User (${userId})`;
  const nowIso = new Date().toISOString();

  await pool.query(
    `INSERT INTO conversations (id, platform, user_id, user_name, last_message, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (id) DO UPDATE SET
       user_name = COALESCE($7, conversations.user_name),
       last_message = EXCLUDED.last_message,
       updated_at = EXCLUDED.updated_at`,
    [key, platform, String(userId), displayName, String(text ?? ""), nowIso, userName || null]
  );

  await pool.query(
    `INSERT INTO messages (conversation_id, direction, text, created_at)
     VALUES ($1, $2, $3, $4)`,
    [key, direction, String(text ?? ""), nowIso]
  );

  if (direction === "incoming") {
    await sendPushToAllDevices({
      title: `${displayName} (${platform})`,
      body: String(text ?? ""),
      data: { conversationId: key, platform, userId: String(userId) },
    });
  }
}

// =====================================
// TELEGRAM AUTO REPLY - KEEP EXISTING BEHAVIOR
// =====================================

function getAutoReply(messageText = "", customReplyText = "") {
  if (customReplyText && customReplyText.trim()) return customReplyText.trim();

  const text = String(messageText).trim().toLowerCase();

  const adminKeywords = [
    "admin", "လူ", "ဆက်သွယ်", "ဖုန်း", "contact", "human", "support",
    "viber", "telegram", "tg", "တယ်လီဂရမ်", "လင့်", "username"
  ];

  if (adminKeywords.some((word) => text.includes(word))) {
    return (
      "ဟုတ်ကဲ့ပါခင်ဗျာ။ Admin ထံသို့ တိုက်ရိုက် ဆက်သွယ်နိုင်ပါပြီ။ 👤💬\n\n" +
      `•📲 Telegram Username: ${TELEGRAM_HANDLE}\n` +
      `•🔗 Telegram Link: ${TELEGRAM_LINK}\n\n` +
      "အထက်ပါ Telegram မှ တစ်ဆင့် Admin ထံ တိုက်ရိုက် မက်ဆေ့ချ်ပို့ပြီး အသေးစိတ် မေးမြန်းဆွေးနွေးနိုင်ပါတယ် ခင်ဗျာ။"
    );
  }

  const priceKeywords = [
    "ဈေးနှုန်း", "စျေးနှုန်း", "ဈေး", "စျေး", "price", "cost",
    "ဘယ်လောက်", "ဝင်ငွေ", "m1", "m2", "m3", "m4", "level"
  ];

  if (priceKeywords.some((word) => text.includes(word))) {
    return (
      "MRM Online Marketing ၏ M Level အဆင့် အလိုက် ဈေးနှုန်းနှင့် နေ့စဉ်ဝင်ငွေ အသေးစိတ်မှာ- 💰 📊\n\n" +
      "• အလုပ်သင်ကာလ: ၂ ရက် (Free)\n" +
      "• M1 Level: ၂၇,၀၀၀ ကျပ် (နေ့စဉ် ဝင်ငွေ ၉၀၀ ကျပ်)\n" +
      "• M2 Level: ၁၂၀,၀၀၀ ကျပ် (နေ့စဉ် ဝင်ငွေ ၄,၀၀၀ ကျပ်)\n" +
      "• M3 Level: ၄၀၀,၀၀၀ ကျပ် (နေ့စဉ် ဝင်ငွေ ၁၃,၅၀၀ ကျပ်)\n" +
      "• M4 Level: ၈၀၀,၀၀၀ ကျပ် (နေ့စဉ် ဝင်ငွေ ၂၈,၀၀၀ ကျပ်)\n\n" +
      "•📌 အလုပ်ကာလသက်တမ်း: ၁ နှစ်\n\n" +
      `•အသေးစိတ် ဆက်သွယ်လိုပါက Telegram ( ${TELEGRAM_HANDLE}): ${TELEGRAM_LINK} သို့မဟုတ် 'admin' ဟု ရိုက်ပို့ပေးပါခင်ဗျာ။`
    );
  }

  const serviceKeywords = [
    "ဝန်ဆောင်မှု", "service", "services", "ဘာတွေလုပ်", "အကြောင်း",
    "အလုပ်သင်", "free", "သက်တမ်း", "ဝန်ထမ်း"
  ];

  if (serviceKeywords.some((word) => text.includes(word))) {
    return (
      "MRM Online Marketing မှ စီစဉ်ပေးထားသော အစီအစဉ်နှင့် အဆင့်များမှာ- 🚀 📋\n\n" +
      "• ပထမအလုပ်သင်ကာလ: ၂ ရက် (Free)\n" +
      "• အမြဲတမ်းဝန်ထမ်း အဆင့်များ: M1, M2, M3, M4 Level\n" +
      "• အလုပ်ကာလသက်တမ်း: ၁ နှစ်\n\n" +
      "ဈေးနှုန်းနှင့် ဝင်ငွေ အသေးစိတ်ကို ကြည့်လိုပါက 'ဈေးနှုန်း' ဟု ရိုက်ပို့နိုင်ပြီး။ " +
      `•Admin နှင့် ဆက်သွယ်လိုပါက Telegram ( ${TELEGRAM_HANDLE}): ${TELEGRAM_LINK} သို့ လာရောက်နိုင်ပါတယ်ခင်ဗျာ။`
    );
  }

  const greetings = ["မင်္ဂလာပါ", "mingalarpar", "hello", "hi", "hey", "ဟယ်လို", "မင်္ဂလာ"];
  if (greetings.some((word) => text.includes(word))) {
    return (
      "မင်္ဂလာပါခင်ဗျာ 🙏✨\n" +
      "MRM Online Marketing မှ နွေးထွေးစွာ ကြိုဆိုပါတယ်။\n\n" +
      "သိလိုသော အချက်အလက်ကို ရွေးချယ် မေးမြန်းနိုင်ပါတယ်-\n" +
      "• 'ဈေးနှုန်း' - M1-M4 ဈေးနှုန်း နှင့် နေ့စဉ်ဝင်ငွေများ ကြည့်ရန်\n" +
      "• 'ဝန်ဆောင်မှု' - အလုပ်သင်ကာလ၊ Level နှင့် ၁ နှစ်သက်တမ်း အကြောင်း သိရန်\n" +
      "• 'admin' - Telegram မှတစ်ဆင့် လူ ကိုယ်တိုင် ဆက်သွယ်ရန်"
    );
  }

  return (
    "မင်္ဂလာပါခင်ဗျာ။ မက်ဆေ့ချ် ပို့ပေးတဲ့ အတွက် ကျေးဇူးတင်ပါတယ်။ 😊\n\n" +
    "'မင်္ဂလာပါ'၊ 'ဈေးနှုန်း'၊ 'ဝန်ဆောင်မှု' သို့မဟုတ် 'admin' ဟု ရိုက်ပြီး မေးမြန်းနိုင်ပါတယ်။\n" +
    `•📲 Telegram: ${TELEGRAM_HANDLE} ( ${TELEGRAM_LINK})`
  );
}

// =====================================
// MRM INBOX AI - MESSENGER ONLY
// =====================================

function extractAssistantText(message) {
  if (!message) return "";

  const content = message.content ?? message.output_text ?? message.text;

  if (typeof content === "string") return content.trim();

  if (Array.isArray(content)) {
    return content.map((part) => {
      if (typeof part === "string") return part;
      if (typeof part?.text === "string") return part.text;
      if (typeof part?.content === "string") return part.content;
      return "";
    }).join("").trim();
  }

  if (content && typeof content === "object") {
    if (typeof content.text === "string") return content.text.trim();
    if (Array.isArray(content.parts)) {
      return content.parts.map((p) => typeof p === "string" ? p : p?.text || "").join("").trim();
    }
  }

  return "";
}

function isBurmeseText(text) {
  return /[\u1000-\u109F\uAA60-\uAA7F]/.test(String(text || ""));
}

function neutralHoldingReply(languageText) {
  if (isBurmeseText(languageText)) {
    return "ဟုတ်ကဲ့ပါ။ မေးမြန်းထားတဲ့အချက်ကို သေချာစစ်ဆေးပြီး ပြန်လည်ဖြေကြားပေးပါမယ်။ ခဏလေးစောင့်ပေးပါနော်။ 😊";
  }
  return "Thanks for your message. I'll check this carefully and get back to you shortly. 😊";
}

function naturalGreetingReply(languageText) {
  if (isBurmeseText(languageText)) {
    return "မင်္ဂလာပါရှင့်/ခင်ဗျာ 😊 MRM Online Marketing မှ ကြိုဆိုပါတယ်။ ဘာအကြောင်းအရာလေး သိချင်ပါသလဲ။ လိုအပ်တာကို ပြောပြပေးပါနော်။";
  }
  return "Hello! Welcome to MRM Online Marketing. 😊 What would you like to know? I'm happy to help.";
}

async function getMessengerAIReply(senderId, messageText) {
  if (!process.env.OPENROUTER_API_KEY) {
    console.log("AI: OPENROUTER_API_KEY is missing");
    return null;
  }

  try {
    const productResult = await pool.query(
      `SELECT name, price, note FROM products ORDER BY id DESC LIMIT 50`
    );
    const products = productResult.rows;

    const historyResult = await pool.query(
      `SELECT direction, text
       FROM messages
       WHERE conversation_id = $1
       ORDER BY id DESC
       LIMIT 18`,
      [`messenger:${senderId}`]
    );
    const history = historyResult.rows.reverse();

    const businessInfo = `
MRM Online Marketing verified information:
- Training period: 2 days (Free)
- M1: 27,000 MMK; stated daily income: 900 MMK
- M2: 120,000 MMK; stated daily income: 4,000 MMK
- M3: 400,000 MMK; stated daily income: 13,500 MMK
- M4: 800,000 MMK; stated daily income: 28,000 MMK
- Employment period: 1 year
- Product/member-service records from the database:
${JSON.stringify(products)}
Important: These are the only supplied business facts. Do not invent or guarantee any other facts.
`;

    const systemPrompt = `
You are the natural, warm customer-service voice of MRM Online Marketing.
Your replies should feel like a thoughtful business owner or experienced staff member personally helping one customer, not like a robot or a scripted call centre.

CUSTOMER EXPERIENCE:
- Speak naturally, warmly, respectfully and confidently, without sounding overly formal.
- Reply in the same language the customer uses. If they mix Burmese and English, follow their natural mix.
- Use the customer's name occasionally only when it feels natural; never force it.
- Read the full recent conversation and continue from where it left off. Do not ask again for information the customer already gave.
- Answer every part of a multi-part question.
- Ask one short, useful follow-up question when you need to understand the customer's needs before recommending something.
- Keep the reply concise and conversational. Avoid repetitive greetings, long menus, generic slogans and repeated disclaimers.
- Do not use the same canned response for every customer.
- Do not claim to be a specific human person. Never mention AI, chatbot, language model, automation, prompts, or internal systems.
- Never send or mention Telegram links or usernames to Messenger customers unless an administrator has specifically provided that information in this conversation (no such information is provided here).

ACCURACY AND TRUST:
- Use only the verified facts below and the customer's conversation context.
- Never invent product names, prices, availability, income, job duties, guarantees, payment terms, policies, deadlines, or promises.
- Treat income figures as supplied information, not guaranteed earnings. Do not promise that a customer will definitely earn them.
- If the database contains a product, use its exact name, price and note. If a field is blank, say you need to check rather than guessing.
- If the question is unclear, ask a simple clarifying question.
- If the answer is not supported by verified information, do not guess. Instead, output the exact marker [[ADMIN_REVIEW]] followed by a short, natural holding message in the customer's language. The marker is for the system only and must never be shown to the customer.
- Also use [[ADMIN_REVIEW]] when the customer requests a human/admin, raises a complaint, reports a payment/order problem, asks for an exception/refund, or the matter needs an administrator's decision.
- Do not say "I have checked" or claim an action was completed unless the supplied conversation/system context confirms it.

VERIFIED BUSINESS INFORMATION:
${businessInfo}
`;

    const response = await fetch("https://openrouter.ai/api/v1/chat/completions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.OPENROUTER_API_KEY}`,
        "Content-Type": "application/json",
        "X-Title": "MRM INBOX",
      },
      body: JSON.stringify({
        model: "openrouter/free",
        messages: [
          { role: "system", content: systemPrompt },
          ...history.map((item) => ({
            role: item.direction === "incoming" ? "user" : "assistant",
            content: item.text,
          })),
        ],
        temperature: 0.55,
        max_tokens: 1200,
      }),
    });

    const data = await response.json().catch(() => ({}));
    const choice = data.choices?.[0];
    const message = choice?.message;
    const reply = extractAssistantText(message);
    const finishReason = String(choice?.finish_reason || "").toLowerCase();

    console.log("MRM AI response:", {
      status: response.status,
      hasChoice: Boolean(choice),
      finishReason,
      contentLength: reply.length,
      hasReasoning: Boolean(message?.reasoning),
      hasError: Boolean(data?.error),
    });

    if (!response.ok) {
      console.error("OpenRouter error:", data?.error || data);
      return null;
    }

    // Never use reasoning as a customer-facing answer.
    if (!reply || finishReason === "length") return null;
    return reply;
  } catch (err) {
    console.error("Messenger AI error:", err.message);
    return null;
  }
}

// Messenger Webhook Verification
app.get("/webhook", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && token === VERIFY_TOKEN) {
    console.log("WEBHOOK VERIFIED");
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// Messenger Incoming Messages
app.post("/webhook", async (req, res) => {
  const body = req.body;
  if (body.object !== "page") return res.sendStatus(404);

  console.log("MESSENGER WEBHOOK RECEIVED:", {
    object: body.object,
    entries: (body.entry || []).length,
    events: (body.entry || []).reduce((n, entry) => n + (entry.messaging || []).length, 0),
  });

  // Acknowledge Meta quickly; process the event afterwards.
  res.status(200).send("EVENT_RECEIVED");

  try {
    for (const entry of body.entry || []) {
      for (const event of entry.messaging || []) {
        if (!event.message || event.message.is_echo || !event.message.text) continue;

        const senderId = event.sender.id;
        const message = event.message.text;
        const userName = await getMessengerUserName(senderId);

        await saveMessage({
          platform: "messenger",
          userId: senderId,
          userName,
          direction: "incoming",
          text: message,
        });

        const settings = await getAppSettings();
        if (!settings.autoReplyEnabled) continue;

        // If Admin has taken over this conversation, do not interrupt them.
        if (await isAdminHandoffActive(senderId)) {
          console.log(`Messenger AI paused for Admin-managed conversation ${senderId}`);
          continue;
        }

        await sendMessengerAutoReply(senderId, message);
      }
    }
  } catch (err) {
    console.error("Messenger webhook error:", err);
  }
});

async function sendMessengerText(recipientId, text) {
  if (!PAGE_ACCESS_TOKEN) throw new Error("PAGE_ACCESS_TOKEN is missing");

  const url = `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messages?access_token=${PAGE_ACCESS_TOKEN}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      recipient: { id: recipientId },
      message: { text: String(text || "").slice(0, 2000) },
    }),
  });

  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(JSON.stringify(result));
  return result;
}

async function sendMessengerAutoReply(senderId, messageText) {
  // Check again immediately before generation/sending to avoid replying after Admin takes over.
  if (await isAdminHandoffActive(senderId)) return;

  const lower = String(messageText || "").trim().toLowerCase();
  const simpleGreeting =
    /^(hi|hey|hello)[\s!,.?]*$/i.test(lower) ||
    ["မင်္ဂလာပါ", "mingalarpar", "ဟယ်လို"].some((word) => lower === word);

  let aiReply = null;
  let customerReply = "";
  let needsAdmin = false;
  let reason = "";

  if (simpleGreeting) {
    customerReply = naturalGreetingReply(messageText);
  } else {
    aiReply = await getMessengerAIReply(senderId, messageText);

    if (aiReply && aiReply.startsWith(ADMIN_REVIEW_MARKER)) {
      needsAdmin = true;
      reason = "AI က အတည်ပြုထားသော အချက်အလက်မလုံလောက်ခြင်း သို့မဟုတ် Admin ဆုံးဖြတ်ချက်လိုအပ်ခြင်း";
      customerReply = aiReply.slice(ADMIN_REVIEW_MARKER.length).trim() || neutralHoldingReply(messageText);
    } else if (aiReply) {
      customerReply = aiReply;
    } else {
      needsAdmin = true;
      reason = "AI အဖြေမရရှိခြင်း၊ API အမှား သို့မဟုတ် အဖြေမပြည့်စုံခြင်း";
      customerReply = neutralHoldingReply(messageText);
    }
  }

  if (needsAdmin) {
    await setAdminHandoff(senderId, true, reason);
  }

  // Admin may have taken over while the AI request was running.
  if (await isAdminHandoffActive(senderId) && !needsAdmin) {
    console.log(`AI reply cancelled because Admin took over ${senderId}`);
    return;
  }

  // Never send the internal marker or Telegram contact details to Messenger customers.
  customerReply = String(customerReply || neutralHoldingReply(messageText))
    .replaceAll(ADMIN_REVIEW_MARKER, "")
    .trim();

  await sendMessengerText(senderId, customerReply);
  await saveMessage({
    platform: "messenger",
    userId: senderId,
    direction: "outgoing",
    text: customerReply,
  });

  if (needsAdmin) {
    console.log(`Admin handoff activated for Messenger customer ${senderId}: ${reason}`);
  }
}

// =====================================
// TELEGRAM WEBHOOK - EXISTING AUTO REPLY
// =====================================

app.post("/tg-webhook", async (req, res) => {
  res.sendStatus(200);

  console.log("TELEGRAM WEBHOOK RECEIVED:", {
    updateId: req.body?.update_id,
    hasMessage: !!req.body?.message,
    hasText: !!req.body?.message?.text,
  });

  try {
    const msg = req.body?.message;
    if (!msg || !msg.text) return;

    const chatId = msg.chat.id;
    const fullName =
      [msg.from?.first_name, msg.from?.last_name].filter(Boolean).join(" ") ||
      msg.from?.username ||
      `TG ${chatId}`;
    const text = msg.text;

    await saveMessage({
      platform: "telegram",
      userId: String(chatId),
      userName: fullName,
      direction: "incoming",
      text,
    });

    const settings = await getAppSettings();
    if (await isAdminHandoffActive(String(chatId), "telegram")) {
      console.log(`Telegram auto-reply paused for Admin-managed conversation ${chatId}`);
      return;
    }

    if (TELEGRAM_BOT_TOKEN && settings.autoReplyEnabled) {
      // Keep Telegram on its existing keyword/custom-reply behavior.
      const reply = getAutoReply(text, settings.customReplyText);

      const tgRes = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text: reply }),
      });

      const tgData = await tgRes.json();
      if (!tgData.ok) throw new Error(JSON.stringify(tgData));

      await saveMessage({
        platform: "telegram",
        userId: String(chatId),
        userName: fullName,
        direction: "outgoing",
        text: reply,
      });
    }
  } catch (err) {
    console.error("Telegram webhook error:", err);
  }
});

// =====================================
// PIN AUTHENTICATION
// =====================================

function checkPin(req, res, next) {
  const pin = req.headers["x-app-pin"];
  if (pin !== APP_PIN) return res.status(401).json({ error: "Invalid PIN" });
  next();
}

// Settings API
app.get("/api/settings", checkPin, async (req, res) => {
  try {
    res.json(await getAppSettings());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/settings", checkPin, async (req, res) => {
  try {
    const autoReplyEnabled = Boolean(req.body?.autoReplyEnabled);
    const customReplyText = String(req.body?.customReplyText ?? "");

    await pool.query(
      `UPDATE app_settings
       SET auto_reply_enabled = $1, custom_reply_text = $2, updated_at = NOW()
       WHERE id = 1`,
      [autoReplyEnabled, customReplyText]
    );

    res.json({ ok: true, autoReplyEnabled, customReplyText });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Admin explicitly resumes automatic replies for either Messenger or Telegram.
app.post("/api/chats/:id/ai-resume", checkPin, async (req, res) => {
  try {
    const id = String(req.params.id || "");
    if (!/^(messenger|telegram):/.test(id)) {
      return res.status(400).json({ error: "Unsupported conversation platform" });
    }

    const result = await pool.query(
      `UPDATE conversations
       SET admin_handoff = FALSE, admin_handoff_reason = ''
       WHERE id = $1
       RETURNING id`,
      [id]
    );

    if (!result.rowCount) return res.status(404).json({ error: "Conversation not found" });
    res.json({ ok: true });
  } catch (err) {
    console.error("Resume automatic replies error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Push Notification Device Registration
app.post("/api/register-device", checkPin, async (req, res) => {
  try {
    const token = String(req.body?.token || "").trim();
    const platform = String(req.body?.platform || "android").trim();

    console.log("Register device hit:", { platform, hasToken: Boolean(token), tokenLen: token.length });
    if (!token) return res.status(400).json({ error: "Missing device token" });

    await pool.query(
      `INSERT INTO device_tokens (token, platform, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (token) DO UPDATE SET platform = EXCLUDED.platform, updated_at = NOW()`,
      [token, platform]
    );

    console.log("Device token saved to DB successfully!");
    res.json({ ok: true });
  } catch (err) {
    console.error("Register device error:", err);
    res.status(500).json({ error: err.message });
  }
});

// =====================================
// PRODUCTS DATABASE API
// =====================================

app.get("/api/products", checkPin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, price, note, created_at
       FROM products
       ORDER BY created_at DESC, id DESC`
    );
    res.json({ products: result.rows });
  } catch (err) {
    console.error("Load products error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/products", checkPin, async (req, res) => {
  try {
    const name = String(req.body?.name || "").trim();
    const price = String(req.body?.price ?? "").trim();
    const note = String(req.body?.note ?? "").trim();

    if (!name) return res.status(400).json({ error: "Product name is required" });

    const result = await pool.query(
      `INSERT INTO products (name, price, note)
       VALUES ($1, $2, $3)
       RETURNING id, name, price, note, created_at`,
      [name, price, note]
    );

    res.status(201).json({ ok: true, product: result.rows[0] });
  } catch (err) {
    console.error("Add product error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.delete("/api/products/:id", checkPin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid product ID" });
    }

    const result = await pool.query(`DELETE FROM products WHERE id = $1 RETURNING id`, [id]);
    if (!result.rowCount) return res.status(404).json({ error: "Product not found" });
    res.json({ ok: true, id });
  } catch (err) {
    console.error("Delete product error:", err);
    res.status(500).json({ error: err.message });
  }
});

// =====================================
// CUSTOMER PROFILE API
// =====================================

app.put("/api/customers/:id", checkPin, async (req, res) => {
  try {
    const id = String(req.params.id);
    const phone = String(req.body?.phone ?? "").trim();
    const notes = String(req.body?.notes ?? "").trim();
    const customerLevel = String(req.body?.customerLevel ?? "ပုံမှန်").trim();
    const allowedLevels = ["VIP", "အရေးကြီး", "ပုံမှန်"];

    if (!allowedLevels.includes(customerLevel)) {
      return res.status(400).json({ error: "Invalid customer level" });
    }

    const result = await pool.query(
      `UPDATE conversations
       SET phone = $1, notes = $2, customer_level = $3
       WHERE id = $4
       RETURNING id, phone, notes, customer_level`,
      [phone, notes, customerLevel, id]
    );

    if (!result.rows.length) return res.status(404).json({ error: "Customer not found" });
    res.json({ ok: true, customer: result.rows[0] });
  } catch (err) {
    console.error("Update customer profile error:", err);
    res.status(500).json({ error: err.message });
  }
});

// =====================================
// CHATS API
// =====================================

app.get("/api/chats", checkPin, async (req, res) => {
  try {
    const convRes = await pool.query(`
      SELECT id, platform, user_id, user_name, last_message, updated_at,
             phone, notes, customer_level, admin_handoff, admin_handoff_reason
      FROM conversations
      ORDER BY updated_at DESC
    `);

    const msgRes = await pool.query(`
      SELECT id, conversation_id, direction, text, created_at
      FROM messages
      ORDER BY id ASC
    `);

    const msgMap = new Map();
    for (const m of msgRes.rows) {
      if (!msgMap.has(m.conversation_id)) msgMap.set(m.conversation_id, []);
      msgMap.get(m.conversation_id).push({
        id: m.id,
        direction: m.direction,
        text: m.text,
        time: new Date(m.created_at).toISOString(),
      });
    }

    const list = convRes.rows.map((c) => ({
      id: c.id,
      platform: c.platform,
      userId: c.user_id,
      userName: c.user_name,
      lastMessage: c.last_message,
      updatedAt: new Date(c.updated_at).toISOString(),
      phone: c.phone || "",
      notes: c.notes || "",
      customerLevel: c.customer_level || "ပုံမှန်",
      adminHandoff: Boolean(c.admin_handoff),
      adminHandoffReason: c.admin_handoff_reason || "",
      messages: msgMap.get(c.id) || [],
    }));

    res.json({ chats: list });
  } catch (err) {
    console.error("Load chats error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Delete one message
app.delete("/api/messages/:id", checkPin, async (req, res) => {
  const messageId = Number(req.params.id);
  if (!Number.isInteger(messageId) || messageId <= 0) {
    return res.status(400).json({ error: "Invalid message ID" });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const deleted = await client.query(
      `DELETE FROM messages WHERE id = $1 RETURNING conversation_id`,
      [messageId]
    );

    if (!deleted.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Message not found" });
    }

    const conversationId = deleted.rows[0].conversation_id;
    await client.query(
      `UPDATE conversations
       SET last_message = COALESCE(
         (SELECT text FROM messages WHERE conversation_id = $1 ORDER BY id DESC LIMIT 1), ''
       ),
       updated_at = COALESCE(
         (SELECT created_at FROM messages WHERE conversation_id = $1 ORDER BY id DESC LIMIT 1), NOW()
       )
       WHERE id = $1`,
      [conversationId]
    );

    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("Delete message error:", err);
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// Delete all messages of one customer conversation
app.delete("/api/chats/:id/messages", checkPin, async (req, res) => {
  const conversationId = req.params.id;
  try {
    const result = await pool.query(
      `UPDATE conversations SET last_message = '', updated_at = NOW()
       WHERE id = $1 RETURNING id`,
      [conversationId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Conversation not found" });

    await pool.query(`DELETE FROM messages WHERE conversation_id = $1`, [conversationId]);
    res.json({ ok: true });
  } catch (err) {
    console.error("Delete all messages error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Delete entire conversation and its messages
app.delete("/api/chats/:id", checkPin, async (req, res) => {
  try {
    const result = await pool.query(
      `DELETE FROM conversations WHERE id = $1 RETURNING id`,
      [req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Conversation not found" });
    res.json({ ok: true });
  } catch (err) {
    console.error("Delete conversation error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Send Message API (manual Admin reply)
app.post("/api/send", checkPin, async (req, res) => {
  const { platform, userId, text } = req.body || {};
  if (!platform || !userId || !text) {
    return res.status(400).json({ error: "Missing fields" });
  }

  try {
    if (platform === "messenger") {
      await sendMessengerText(userId, text);
    } else if (platform === "telegram") {
      if (!TELEGRAM_BOT_TOKEN) {
        return res.status(400).json({ error: "TELEGRAM_BOT_TOKEN is missing" });
      }

      const tgRes = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: userId, text }),
      });

      const tgData = await tgRes.json();
      if (!tgData.ok) throw new Error(JSON.stringify(tgData));
    } else {
      return res.status(400).json({ error: "Unsupported platform" });
    }

    await saveMessage({
      platform,
      userId: String(userId),
      direction: "outgoing",
      text,
    });

    // A manual reply means Admin is handling this customer on either channel.
    // Pause that customer's automatic replies until Admin explicitly resumes them.
    await setAdminHandoff(
      String(userId),
      true,
      "Admin ကိုယ်တိုင် စကားဝိုင်းကို ကိုင်တွယ်နေသည်",
      platform
    );

    res.json({ ok: true });
  } catch (err) {
    console.error("App send error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Root health page
app.get("/", (req, res) => {
  res.send("Messenger Auto Reply Bot is running!");
});

// Start Server
const PORT = process.env.PORT || 10000;

initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Bot running on port ${PORT}`);
      refreshOldMessengerNames();
    });
  })
  .catch((err) => {
    console.error("Database init error:", err);
    process.exit(1);
  });