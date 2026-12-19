export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET") {
      const mode = url.searchParams.get("hub.mode");
      const token = url.searchParams.get("hub.verify_token");
      const challenge = url.searchParams.get("hub.challenge");
      if (mode === "subscribe" && token === env.VERIFY_TOKEN) {
        console.log("META_WEBHOOK_VERIFY", { result: "success" });
        return new Response(challenge, { status: 200 });
      }
      console.warn("META_WEBHOOK_VERIFY", { result: "rejected", mode });
      return new Response("Forbidden", { status: 403 });
    }
    if (request.method === "POST") {
      let body;
      try {
        body = await request.text();
      } catch (error) {
        console.error("META_WEBHOOK_READ_FAILED", { error: error?.name || "Error" });
        return new Response("Unable to read request", { status: 500 });
      }
      try {
        await env.MESSENGER_QUEUE.send({
          body,
          signature: request.headers.get("x-hub-signature-256")
        });
        console.log("META_WEBHOOK_QUEUED", { bodyBytes: new TextEncoder().encode(body).length });
        return new Response("EVENT_RECEIVED", { status: 200 });
      } catch (error) {
        console.error("META_WEBHOOK_QUEUE_SEND_FAILED", { error: error?.name || "Error" });
        return new Response("Queue unavailable", { status: 503 });
      }
    }
    return new Response("Method Not Allowed", { status: 405 });
  },
  async queue(batch, env) {
    console.log("MESSENGER_QUEUE_BATCH", { count: batch.messages.length });
    for (const message of batch.messages) {
      try {
        const response = await fetch("https://my-first-project-wzdb.onrender.com/webhook", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(message.body.signature ? { "x-hub-signature-256": message.body.signature } : {})
          },
          body: message.body.body
        });
        if (response.ok) {
          console.log("MESSENGER_RENDER_DELIVERY_OK", { status: response.status, attempt: message.attempts });
          message.ack();
        } else {
          console.error("MESSENGER_RENDER_DELIVERY_FAILED", { status: response.status, attempt: message.attempts });
          message.retry();
        }
      } catch (error) {
        console.error("MESSENGER_RENDER_FETCH_FAILED", { error: error?.name || "Error", attempt: message.attempts });
        message.retry();
      }
    }
  }
};
