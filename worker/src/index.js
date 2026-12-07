// Chatroom relay: Cloudflare Worker + one Durable Object per room.
// It only ever sees ciphertext, public keys and display names in join requests.
// It stores the last KEEP events per room so people who were offline can catch up.

import { DurableObject } from "cloudflare:workers";

const ALLOWED_ORIGINS = [
  "https://raymalonemac.github.io",
  "http://localhost:8000",
  "http://127.0.0.1:8000",
];
const MAX_FRAME = 16 * 1024;   // bytes per incoming message
const KEEP = 1000;             // events kept per room
const REPLAY = 400;            // events sent to a client when it connects
const CHUNK = 50;              // events per history frame
const ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
const B64_RE = /^[A-Za-z0-9+/=_-]+$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/") return new Response("chatroom relay ok\n");
    if (url.pathname !== "/ws") return new Response("not found\n", { status: 404 });
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket\n", { status: 426 });
    }
    const origin = request.headers.get("Origin") || "";
    if (!ALLOWED_ORIGINS.includes(origin)) return new Response("forbidden\n", { status: 403 });

    const room = url.searchParams.get("room") || "";
    const token = url.searchParams.get("t") || "";
    if (!ID_RE.test(room) || !TOKEN_RE.test(token)) {
      return new Response("bad room\n", { status: 400 });
    }
    const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
    return stub.fetch(request);
  },
};

async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function str(v, max) {
  return typeof v === "string" && v.length > 0 && v.length <= max;
}

// Only these shapes are stored and relayed. Everything else is dropped.
function clean(m) {
  if (!m || typeof m !== "object") return null;
  switch (m.type) {
    case "msg":
      if (!str(m.iv, 32) || !str(m.ct, MAX_FRAME) || !B64_RE.test(m.iv) || !B64_RE.test(m.ct)) return null;
      return { type: "msg", iv: m.iv, ct: m.ct };
    case "join":
      if (!str(m.name, 40) || !str(m.fp, 64) || !str(m.pub, 1024) || !B64_RE.test(m.pub)) return null;
      return { type: "join", name: m.name, fp: m.fp, pub: m.pub };
    case "grant":
      if (!str(m.to, 64) || !str(m.by, 40) || !str(m.key, 1024) || !B64_RE.test(m.key)) return null;
      return { type: "grant", to: m.to, by: m.by, key: m.key };
    default:
      return null;
  }
}

export class ChatRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, data TEXT NOT NULL);"
    );
    // Keep-alive pings are answered without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request) {
    const url = new URL(request.url);
    const hash = await sha256hex(url.searchParams.get("t") || "");
    const row = this.sql.exec("SELECT v FROM meta WHERE k = 'token'").toArray()[0];
    if (!row) {
      // First visit creates the room and locks it to this invite token.
      this.sql.exec("INSERT INTO meta (k, v) VALUES ('token', ?)", hash);
    } else if (row.v !== hash) {
      return new Response("bad invite\n", { status: 403 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);

    const rows = this.sql
      .exec("SELECT id, ts, data FROM (SELECT * FROM events ORDER BY id DESC LIMIT ?) ORDER BY id ASC", REPLAY)
      .toArray();
    const events = rows.map((r) => ({ id: r.id, ts: r.ts, ...JSON.parse(r.data) }));
    for (let i = 0; i < events.length; i += CHUNK) {
      server.send(JSON.stringify({ type: "history", events: events.slice(i, i + CHUNK) }));
    }
    server.send(JSON.stringify({ type: "ready" }));
    this.presence();
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== "string" || message.length > MAX_FRAME) return;
    let m;
    try { m = clean(JSON.parse(message)); } catch { return; }
    if (!m) return;

    const ts = Date.now();
    const data = JSON.stringify(m);
    const id = this.sql.exec("INSERT INTO events (ts, data) VALUES (?, ?) RETURNING id", ts, data).one().id;
    this.sql.exec("DELETE FROM events WHERE id <= ?", id - KEEP);

    const out = JSON.stringify({ type: "event", event: { id, ts, ...m } });
    for (const s of this.ctx.getWebSockets()) {
      try { s.send(out); } catch {}
    }
  }

  async webSocketClose(ws, code) {
    try { ws.close(code === 1005 ? 1000 : code, "bye"); } catch {}
    this.presence(ws);
  }

  async webSocketError(ws) {
    this.presence(ws);
  }

  presence(gone) {
    const open = this.ctx.getWebSockets().filter((s) => s !== gone && s.readyState === 1);
    const out = JSON.stringify({ type: "presence", n: open.length });
    for (const s of open) {
      try { s.send(out); } catch {}
    }
  }
}
