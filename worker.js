export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET") {
      const mode = url.searchParams.get("hub.mode");
      const token = (url.searchParams.get("hub.verify_token") || "").trim();
      const expectedToken = (env.VERIFY_TOKEN || "").trim();
      const challenge = url.searchParams.get("hub.challenge");

      if (mode === "subscribe" && token && expectedToken && token === expectedToken) {
        return new Response(challenge, { status: 200 });
      }

      return new Response("Forbidden", { status: 403 });
    }

    if (request.method === "POST") {
      const body = await request.text();
      let metaObject = "unparseable";
      let entries = 0;
      let messagingEvents = 0;

      try {
        const payload = JSON.parse(body);
        metaObject = typeof payload?.object === "string" ? payload.object : "missing";
        entries = Array.isArray(payload?.entry) ? payload.entry.length : 0;
        messagingEvents = Array.isArray(payload?.entry)
          ? payload.entry.reduce(
              (total, entry) => total + (Array.isArray(entry?.messaging) ? entry.messaging.length : 0),
              0
            )
          : 0;
      } catch {
        // Keep Meta's webhook response path independent of diagnostic parsing.
      }

      await env.MESSENGER_QUEUE.send({
        body,
        signature: request.headers.get("x-hub-signature-256")
      });

      console.log("MRM_WEBHOOK_ACCEPTED", {
        metaObject,
        entries,
        messagingEvents
      });

      return new Response("EVENT_RECEIVED", { status: 200 });
    }

    return new Response("Method Not Allowed", { status: 405 });
  },

  async queue(batch) {
    for (const message of batch.messages) {
      let metaObject = "unparseable";
      let entries = 0;
      let messagingEvents = 0;

      try {
        const payload = JSON.parse(message.body?.body || "");
        metaObject = typeof payload?.object === "string" ? payload.object : "missing";
        entries = Array.isArray(payload?.entry) ? payload.entry.length : 0;
        messagingEvents = Array.isArray(payload?.entry)
          ? payload.entry.reduce(
              (total, entry) => total + (Array.isArray(entry?.messaging) ? entry.messaging.length : 0),
              0
            )
          : 0;
      } catch {
        // Do not log customer message content or identifiers.
      }

      console.log("MRM_QUEUE_DELIVERY_START", {
        queueMessageId: message.id,
        metaObject,
        entries,
        messagingEvents
      });

      try {
        const response = await fetch(
          "https://my-first-project-wzdb.onrender.com/webhook",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              ...(message.body?.signature
                ? { "x-hub-signature-256": message.body.signature }
                : {})
            },
            body: message.body?.body
          }
        );

        if (response.ok) {
          console.log("MRM_QUEUE_DELIVERY_ACK", {
            queueMessageId: message.id,
            status: response.status,
            messagingEvents
          });
          message.ack();
        } else {
          console.error("MRM_QUEUE_DELIVERY_RETRY", {
            queueMessageId: message.id,
            status: response.status,
            messagingEvents
          });
          message.retry();
        }
      } catch (error) {
        console.error("MRM_QUEUE_DELIVERY_RETRY", {
          queueMessageId: message.id,
          errorName: error?.name || "UnknownError",
          messagingEvents
        });
        message.retry();
      }
    }
  }
};
