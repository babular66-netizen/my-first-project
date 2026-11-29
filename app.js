const express = require("express");
const path = require("path");
const { Pool } = require("pg");

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const PAGE_ACCESS_TOKEN = process.env.PAGE_ACCESS_TOKEN;
const GRAPH_API_VERSION = process.env.GRAPH_API_VERSION || "v23.0";
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const APP_PIN = process.env.APP_PIN || "1234";

const TELEGRAM_USERNAME = "Koko_tun_biz";
const TELEGRAM_HANDLE = `@${TELEGRAM_USERNAME}`;
const TELEGRAM_LINK = `https://t.me/${TELEGRAM_USERNAME}`;

// Persistent PostgreSQL chat store (server restart ဖြစ်လည်း chat history မပျောက်ပါ)
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false,
});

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
}

async function saveMessage({ platform, userId, userName, direction, text }) {
  const key = `${platform}:${userId}`;
  const displayName = userName || `${platform.toUpperCase()} User (${userId})`;
  const nowIso = new Date().toISOString();

  await pool.query(
    `
    INSERT INTO conversations (id, platform, user_id, user_name, last_message, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6)
    ON CONFLICT (id) DO UPDATE SET
      user_name = COALESCE($7, conversations.user_name),
      last_message = EXCLUDED.last_message,
      updated_at = EXCLUDED.updated_at;
    `,
    [key, platform, String(userId), displayName, text, nowIso, userName || null]
  );

  await pool.query(
    `
    INSERT INTO messages (conversation_id, direction, text, created_at)
    VALUES ($1, $2, $3, $4);
    `,
    [key, direction, text, nowIso]
  );
}

function getAutoReply(messageText = "") {
  const text = String(messageText).trim().toLowerCase();

  // ၁။ Admin / Telegram ဆီ လွှဲရန်
  const adminKeywords = [
    "admin", "လူ", "ဆက်သွယ်", "ဖုန်း",
    "contact", "human",
    "support", "viber", "telegram",
    "tg", "တယ်လီဂရမ်", "လင့်", "username"
  ];
  if (adminKeywords.some((word) => text.includes(word))) {
    return (
      "ဟုတ်ကဲ့ပါခင်ဗျာ။ Admin ထံသို့ တိုက်ရိုက် ဆက်သွယ်နိုင်ပါပြီ။ 👤💬\n\n" +
      `•📲 Telegram Username: ${TELEGRAM_HANDLE}\n` +
      `•🔗 Telegram Link: ${TELEGRAM_LINK}\n\n` +
      "အထက်ပါ Telegram မှ " +
      "တစ်ဆင့် Admin ထံ တိုက်ရိုက် မက်ဆေ့ချ်ပို့ပြီး " +
      "အသေးစိတ် မေးမြန်းဆွေးနွေးနိုင်ပါတယ် ခင်ဗျာ။"
    );
  }

  // ၂။ ဈေးနှုန်း / M Level / ဝင်ငွေ မေးခြင်း
  const priceKeywords = [
    "ဈေးနှုန်း", "စျေးနှုန်း", "ဈေး", "စျေး",
    "price", "cost",
    "ဘယ်လောက်", "ဝင်ငွေ", "m1", "m2",
    "m3", "m4", "level"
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

  // ၃။ ဝန်ဆောင်မှု / အလုပ်သင် / သက်တမ်း မေးခြင်း
  const serviceKeywords = [
    "ဝန်ဆောင်မှု", "service", "services",
    "ဘာတွေလုပ်", "အကြောင်း",
    "အလုပ်သင်", "free", "သက်တမ်း",
    "ဝန်ထမ်း"
  ];
  if (serviceKeywords.some((word) => text.includes(word))) {
    return (
      "MRM Online Marketing မှ စီစဉ်ပေး ထားသော အစီအစဉ်နှင့် အဆင့်များမှာ- 🚀 📋\n\n" +
      "• ပထမအလုပ်သင်ကာလ: ၂ ရက် (Free)\n" +
      "• အမြဲတမ်းဝန်ထမ်း အဆင့် များ: M1, M2, M3, M4 Level\n" +
      "• အလုပ်ကာလသက်တမ်း: ၁ နှစ်\n\n" +
      "ဈေးနှုန်းနှင့် ဝင်ငွေ အသေးစိတ်ကို ကြည့်လိုပါ က 'ဈေးနှုန်း' ဟု ရိုက်ပို့နိုင်ပြီး။ " +
      `•Admin နှင့် ဆက်သွယ်လိုပါက Telegram ( ${TELEGRAM_HANDLE}): ${TELEGRAM_LINK} သို့ လာရောက်နိုင်ပါတယ်ခင်ဗျာ။`
    );
  }

  // ၄။ နှုတ်ဆက်စာ
  const greetings = [
    "မင်္ဂလာပါ",
    "mingalarpar", "hello", "hi", "hey",
    "ဟယ်လို", "မင်္ဂလာ"
  ];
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

  // ၅။ Default ပြန်စာ
  return (
    "မင်္ဂလာပါခင်ဗျာ။ မက်ဆေ့ချ် ပို့ပေးတဲ့ အတွက် ကျေးဇူးတင်ပါတယ်။ 😊\n\n" +
    "'မင်္ဂလာပါ'၊ 'ဈေးနှုန်း'၊ 'ဝန်ဆောင်မှု' သို့မဟုတ် 'admin' ဟု ရိုက်ပြီး မေးမြန်းနိုင်ပါတယ်။\n" +
    `•📲 Telegram: ${TELEGRAM_HANDLE} ( ${TELEGRAM_LINK})`
  );
}

// Messenger Webhook verification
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

// Receive Messenger messages
app.post("/webhook", async (req, res) => {
  const body = req.body;
  if (body.object !== "page") {
    return res.sendStatus(404);
  }

  res.status(200).send("EVENT_RECEIVED");

  try {
    for (const entry of body.entry || []) {
      for (const event of entry.messaging || []) {
        if (event.message && !event.message.is_echo && event.message.text) {
          const senderId = event.sender.id;
          const message = event.message.text;

          await saveMessage({
            platform: "messenger",
            userId: senderId,
            direction: "incoming",
            text: message,
          });

          await sendReply(senderId, message);
        }
      }
    }
  } catch (err) {
    console.error("Messenger webhook error:", err);
  }
});

// Send Messenger message
async function sendMessengerText(recipientId, text) {
  if (!PAGE_ACCESS_TOKEN) {
    throw new Error("PAGE_ACCESS_TOKEN is missing");
  }
  const url = `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messages?access_token=${PAGE_ACCESS_TOKEN}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      recipient: { id: recipientId },
      message: { text },
    }),
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(JSON.stringify(result));
  }
  return result;
}

async function sendReply(senderId, message) {
  const reply = getAutoReply(message);
  await sendMessengerText(senderId, reply);
  await saveMessage({
    platform: "messenger",
    userId: senderId,
    direction: "outgoing",
    text: reply,
  });
}

// Telegram Bot Webhook
app.post("/tg-webhook", async (req, res) => {
  res.sendStatus(200);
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

    if (TELEGRAM_BOT_TOKEN) {
      const reply = getAutoReply(text);
      const tgRes = await fetch(
        `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ chat_id: chatId, text: reply }),
        }
      );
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

// Auth check middleware for App APIs
function checkPin(req, res, next) {
  const pin = req.headers["x-app-pin"];
  if (pin !== APP_PIN) {
    return res.status(401).json({ error: "Invalid PIN" });
  }
  next();
}

// Get all conversations from PostgreSQL
app.get("/api/chats", checkPin, async (req, res) => {
  try {
    const convRes = await pool.query(`
      SELECT id, platform, user_id, user_name, last_message, updated_at
      FROM conversations
      ORDER BY updated_at DESC;
    `);

    const msgRes = await pool.query(`
      SELECT conversation_id, direction, text, created_at
      FROM messages
      ORDER BY id ASC;
    `);

    const msgMap = new Map();
    for (const m of msgRes.rows) {
      if (!msgMap.has(m.conversation_id)) {
        msgMap.set(m.conversation_id, []);
      }
      msgMap.get(m.conversation_id).push({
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
      messages: msgMap.get(c.id) || [],
    }));

    res.json({ chats: list });
  } catch (err) {
    console.error("Load chats error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Send reply from App to Messenger or Telegram
app.post("/api/send", checkPin, async (req, res) => {
  const { platform, userId, text } = req.body;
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
      const tgRes = await fetch(
        `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ chat_id: userId, text }),
        }
      );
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

    res.json({ ok: true });
  } catch (err) {
    console.error("App send error:", err);
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 10000;
initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Bot running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database init error:", err);
    process.exit(1);
  });