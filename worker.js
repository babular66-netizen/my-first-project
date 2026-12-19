export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET") {
      const mode = url.searchParams.get("hub.mode");
      const token = url.searchParams.get("hub.verify_token");
      const challenge = url.searchParams.get("hub.challenge");

      if (mode === "subscribe" && token === env.VERIFY_TOKEN) {
        console.log("META_WEBHOOK_VERIFY success");
        return new Response(challenge, { status: 200 });
      }

      console.warn("META_WEBHOOK_VERIFY rejected");
      return new Response("Forbidden", { status: 403 });
    }

    if (request.method === "POST") {
      let body;
      try {
        body = await request.text();
      } catch (error) {
        console.error("META_WEBHOOK_READ_FAILED", error?.name || "Error");
        return new Response("Unable to read webhook body", { status: 400 });
      }

      try {
        await env.MESSENGER_QUEUE.send({
          body,
          signature: request.headers.get("x-hub-signature-256")
        });
        // Never log the payload, signature, sender ID, or customer message.
        console.log("META_WEBHOOK_QUEUED", { bodyBytes: new TextEncoder().encode(body).length });
        return new Response("EVENT_RECEIVED", { status: 200 });
      } catch (error) {
        console.error("META_WEBHOOK_QUEUE_SEND_FAILED", {
          errorName: error?.name || "Error"
        });
        // Return non-2xx so Meta can retry instead of silently losing the event.
        return new Response("Queue unavailable", { status: 503 });
      }
    }

    return new Response("Method Not Allowed", { status: 405 });
  },

  async queue(batch) {
    console.log("MESSENGER_QUEUE_BATCH", { messageCount: batch.messages.length });

    for (const message of batch.messages) {
      try {
        const response = await fetch(
          "https://my-first-project-wzdb.onrender.com/webhook",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              ...(message.body.signature
                ? { "x-hub-signature-256": message.body.signature }
                : {})
            },
            body: message.body.body
          }
        );

        if (response.ok) {
          message.ack();
          console.log("MESSENGER_RENDER_DELIVERY_OK", {
            status: response.status,
            attempt: message.attempts
          });
        } else {
          message.retry();
          console.error("MESSENGER_RENDER_DELIVERY_RETRY", {
            status: response.status,
            attempt: message.attempts
          });
        }
      } catch (error) {
        message.retry();
        console.error("MESSENGER_RENDER_DELIVERY_ERROR", {
          errorName: error?.name || "Error",
          attempt: message.attempts
        });
      }
    }
  }
};
