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

      await env.MESSENGER_QUEUE.send({
        body,
        signature: request.headers.get("x-hub-signature-256")
      });

      return new Response("EVENT_RECEIVED", { status: 200 });
    }

    return new Response("Method Not Allowed", { status: 405 });
  },

  async queue(batch, env) {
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
        } else {
          message.retry();
        }
      } catch (error) {
        message.retry();
      }
    }
  }
};
