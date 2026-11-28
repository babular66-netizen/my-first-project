
const express = require("express");

const app = express();

app.use(express.json());

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const PAGE_ACCESS_TOKEN = process.env.PAGE_ACCESS_TOKEN;
const GRAPH_API_VERSION = process.env.GRAPH_API_VERSION || "v23.0";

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

  let reply = "မင်္ဂလာပါရှင့်။ ဆက်သွယ်ပေးတဲ့အတွက် ကျေးဇူးတင်ပါတယ်။ ဘာများကူညီပေးရမလဲရှင့်။";

  const text = message.toLowerCase();

  if (text.includes("price") || text.includes("စျေး") || text.includes("ဈေး")) {

    reply = "ပစ္စည်းဈေးနှုန်းသိရှိလိုပါက မေးမြန်းနိုင်ပါတယ်ရှင့်။";

  } else if (text.includes("hello") || text.includes("မင်္ဂလာ")) {

    reply = "မင်္ဂလာပါရှင့်။ ကျွန်မတို့ Page မှ ကြိုဆိုပါတယ်။ ဘာများကူညီပေးရမလဲရှင့်။";

  } else if (text.includes("thank") || text.includes("ကျေးဇူး")) {

    reply = "ကျေးဇူးတင်ပါတယ်ရှင့်။ ထပ်မံမေးမြန်းနိုင်ပါတယ်။";
  }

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
