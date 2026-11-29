const express = require("express");

const app = express();

app.use(express.json());

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const PAGE_ACCESS_TOKEN = process.env.PAGE_ACCESS_TOKEN;
const GRAPH_API_VERSION = process.env.GRAPH_API_VERSION || "v23.0";

const TELEGRAM_USERNAME = "Koko_tun_biz";
const TELEGRAM_HANDLE = `@${TELEGRAM_USERNAME}`;
const TELEGRAM_LINK = `https://t.me/${TELEGRAM_USERNAME}`;

function getAutoReply(messageText = "") {
  const text = String(messageText).trim().toLowerCase();

  // ၁။ Admin / Telegram ဆီ လွှဲရန်
  const adminKeywords = [
    "admin", "လူ", "ဆက်သွယ်", "ဖုန်း", "contact", "human",
    "support", "viber", "telegram", "tg", "တယ်လီဂရမ်", "လင့်", "username"
  ];
  if (adminKeywords.some((word) => text.includes(word))) {
    return (
      "ဟုတ်ကဲ့ပါခင်ဗျာ။ Admin ထံသို့ တိုက်ရိုက်ဆက်သွယ်နိုင်ပါပြီ။ 👤💬\n\n" +
      `📲 Telegram Username: ${TELEGRAM_HANDLE}\n` +
      `🔗 Telegram Link: ${TELEGRAM_LINK}\n\n` +
      "အထက်ပါ Telegram မှတစ်ဆင့် Admin ထံ တိုက်ရိုက် မက်ဆေ့ချ်ပို့ပြီး " +
      "အသေးစိတ် မေးမြန်းဆွေးနွေးနိုင်ပါတယ်ခင်ဗျာ။"
    );
  }

  // ၂။ ဈေးနှုန်း / M Level / ဝင်ငွေ မေးခြင်း
  const priceKeywords = [
    "ဈေးနှုန်း", "စျေးနှုန်း", "ဈေး", "စျေး", "price", "cost",
    "ဘယ်လောက်", "ဝင်ငွေ", "m1", "m2", "m3", "m4", "level"
  ];
  if (priceKeywords.some((word) => text.includes(word))) {
    return (
      "MRM Online Marketing ၏ M Level အဆင့်အလိုက် ဈေးနှုန်းနှင့် နေ့စဉ်ဝင်ငွေ အသေးစိတ်မှာ— 💰📊\n\n" +
      "• အလုပ်သင်ကာလ: ၂ ရက် (Free)\n" +
      "• M1 Level: ၂၇,၀၀၀ ကျပ် (နေ့စဉ်ဝင်ငွေ ၉၀၀ ကျပ်)\n" +
      "• M2 Level: ၁၂၀,၀၀၀ ကျပ် (နေ့စဉ်ဝင်ငွေ ၄,၀၀၀ ကျပ်)\n" +
      "• M3 Level: ၄၀၀,၀၀၀ ကျပ် (နေ့စဉ်ဝင်ငွေ ၁၃,၅၀၀ ကျပ်)\n" +
      "• M4 Level: ၈၀၀,၀၀၀ ကျပ် (နေ့စဉ်ဝင်ငွေ ၂၈,၀၀၀ ကျပ်)\n\n" +
      "📌 အလုပ်ကာလသက်တမ်း: ၁ နှစ်\n\n" +
      `အသေးစိတ် ဆက်သွယ်လိုပါက Telegram (${TELEGRAM_HANDLE}): ${TELEGRAM_LINK} သို့မဟုတ် 'admin' ဟု ရိုက်ပို့ပေးပါခင်ဗျာ။`
    );
  }

  // ၃။ ဝန်ဆောင်မှု / အလုပ်သင် / သက်တမ်း မေးခြင်း
  const serviceKeywords = [
    "ဝန်ဆောင်မှု", "service", "services", "ဘာတွေလုပ်", "အကြောင်း",
    "အလုပ်သင်", "free", "သက်တမ်း", "ဝန်ထမ်း"
  ];
  if (serviceKeywords.some((word) => text.includes(word))) {
    return (
      "MRM Online Marketing မှ စီစဉ်ပေးထားသော အစီအစဉ်နှင့် အဆင့်များမှာ— 🚀📋\n\n" +
      "• ပထမအလုပ်သင်ကာလ: ၂ ရက် (Free)\n" +
      "• အမြဲတမ်းဝန်ထမ်း အဆင့်များ: M1, M2, M3, M4 Level\n" +
      "• အလုပ်ကာလသက်တမ်း: ၁ နှစ်\n\n" +
      "ဈေးနှုန်းနှင့် ဝင်ငွေ အသေးစိတ်ကို ကြည့်လိုပါက 'ဈေးနှုန်း' ဟု ရိုက်ပို့နိုင်ပြီး၊ " +
      `Admin နှင့် ဆက်သွယ်လိုပါက Telegram (${TELEGRAM_HANDLE}): ${TELEGRAM_LINK} သို့ လာရောက်နိုင်ပါတယ်ခင်ဗျာ။`
    );
  }

  // ၄။ နှုတ်ဆက်စာ
  const greetings = ["မင်္ဂလာပါ", "mingalarpar", "hello", "hi", "hey", "ဟယ်လို", "မင်္ဂလာ"];
  if (greetings.some((word) => text.includes(word))) {
    return (
      "မင်္ဂလာပါခင်ဗျာ 🙏✨\n" +
      "MRM Online Marketing မှ နွေးထွေးစွာ ကြိုဆိုပါတယ်။\n\n" +
      "သိလိုသော အချက်အလက်ကို ရွေးချယ်မေးမြန်းနိုင်ပါတယ်—\n" +
      "• 'ဈေးနှုန်း' — M1–M4 ဈေးနှုန်းနှင့် နေ့စဉ်ဝင်ငွေများ ကြည့်ရန်\n" +
      "• 'ဝန်ဆောင်မှု' — အလုပ်သင်ကာလ၊ Level နှင့် ၁ နှစ်သက်တမ်း အကြောင်း သိရန်\n" +
      "• 'admin' — Telegram မှတစ်ဆင့် လူကိုယ်တိုင် ဆက်သွယ်ရန်"
    );
  }

  // ၅။ Default ပြန်စာ
  return (
    "မင်္ဂလာပါခင်ဗျာ။ မက်ဆေ့ချ် ပို့ပေးတဲ့အတွက် ကျေးဇူးတင်ပါတယ်။ 😊\n\n" +
    "'မင်္ဂလာပါ'၊ 'ဈေးနှုန်း'၊ 'ဝန်ဆောင်မှု' သို့မဟုတ် 'admin' ဟု ရိုက်ပြီး မေးမြန်းနိုင်ပါတယ်။\n" +
    `📲 Telegram: ${TELEGRAM_HANDLE} (${TELEGRAM_LINK})`
  );
}

// Home page
app.get("/", (req, res) => {
  res.send("Messenger Auto Reply Bot is running!");
});

// Webhook verification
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
app.post("/webhook", (req, res) => {
  const body = req.body;

  if (body.object !== "page") {
    return res.sendStatus(404);
  }

  res.status(200).send("EVENT_RECEIVED");

  for (const entry of (body.entry || [])) {
    for (const event of (entry.messaging || [])) {
      if (
        event.message &&
        !event.message.is_echo &&
        event.message.text
      ) {
        const senderId = event.sender.id;
        const message = event.message.text;

        console.log("Message:", message);

        sendReply(senderId, message).catch(console.error);
      }
    }
  }
});

// Automatic reply
async function sendReply(senderId, message) {
  if (!PAGE_ACCESS_TOKEN) {
    console.error("PAGE_ACCESS_TOKEN is missing");
    return;
  }

  const reply = getAutoReply(message);

  const url = `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messages?access_token=${PAGE_ACCESS_TOKEN}`;

  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      recipient: {
        id: senderId
      },
      message: {
        text: reply
      }
    })
  });

  const result = await response.json();

  if (!response.ok) {
    console.error("Messenger API error:", result);
  } else {
    console.log("Reply sent successfully");
  }
}

// Start server
const PORT = process.env.PORT || 10000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Bot running on port ${PORT}`);
});
