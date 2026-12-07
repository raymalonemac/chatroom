// Chatroom relay: Cloudflare Worker + one Durable Object per room.
// It only ever sees ciphertext, public keys and display names in join requests.
// It stores the last KEEP events per room so people who were offline can catch up,
// and encrypted files (up to MAX_FILE each, deleted FILE_TTL after upload, FILE_CAP per room).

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
const MAX_FILE = 50 * 1024 * 1024;        // bytes per encrypted file
const FILE_CAP = 1024 * 1024 * 1024;      // bytes of files kept per room; oldest go first
const PIECE = 1024 * 1024;                // SQLite rows stay well under the 2 MB limit
const FILE_TTL = 3 * 24 * 60 * 60 * 1000;  // files are deleted 3 days after upload

function cors(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, PUT, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/") return new Response("chatroom relay ok\n");
    if (url.pathname === "/file") return fileRoute(request, env, url);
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

async function fileRoute(request, env, url) {
  const origin = request.headers.get("Origin") || "";
  if (!ALLOWED_ORIGINS.includes(origin)) return new Response("forbidden\n", { status: 403 });
  const h = cors(origin);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: h });
  if (request.method !== "GET" && request.method !== "PUT") return new Response("method\n", { status: 405, headers: h });
  const room = url.searchParams.get("room") || "";
  const token = url.searchParams.get("t") || "";
  const id = url.searchParams.get("id") || "";
  if (!ID_RE.test(room) || !TOKEN_RE.test(token) || !ID_RE.test(id)) {
    return new Response("bad request\n", { status: 400, headers: h });
  }
  const res = await env.ROOMS.get(env.ROOMS.idFromName(room)).fetch(request);
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(h)) out.headers.set(k, v);
  return out;
}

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
    case "auth":   // hash of a secret only key holders can derive; set once per room
      if (!str(m.h, 64) || !/^[0-9a-f]{64}$/.test(m.h)) return null;
      return { type: "auth", h: m.h };
    case "clear":  // proof is that secret; checked, never stored
      if (!str(m.proof, 64) || !/^[0-9a-f]{64}$/.test(m.proof) || !str(m.by, 40)) return null;
      return { type: "clear", by: m.by, proof: m.proof };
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
      "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, data TEXT NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, ts INTEGER NOT NULL, size INTEGER NOT NULL, pieces INTEGER NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS pieces (fid TEXT NOT NULL, n INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (fid, n));"
    );
    // Keep-alive pings are answered without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request) {
    const url = new URL(request.url);
    const hash = await sha256hex(url.searchParams.get("t") || "");
    const row = this.sql.exec("SELECT v FROM meta WHERE k = 'token'").toArray()[0];
    if (row && row.v !== hash) return new Response("bad invite\n", { status: 403 });
    if (url.pathname === "/file") {
      if (!row) return new Response("no room\n", { status: 404 });   // files only for rooms that exist
      return request.method === "PUT" ? this.putFile(request, url.searchParams.get("id"))
                                      : this.getFile(url.searchParams.get("id"));
    }
    if (request.headers.get("Upgrade") !== "websocket") return new Response("expected websocket\n", { status: 426 });
    // First visit creates the room and locks it to this invite token.
    if (!row) this.sql.exec("INSERT INTO meta (k, v) VALUES ('token', ?)", hash);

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
    const auth = this.sql.exec("SELECT 1 FROM meta WHERE k = 'auth'").toArray().length > 0;
    server.send(JSON.stringify({ type: "ready", auth }));
    this.presence();
    return new Response(null, { status: 101, webSocket: client });
  }

  // Files arrive already encrypted. They are stored in 1 MB pieces and streamed back.
  async putFile(request, id) {
    if (Number(request.headers.get("Content-Length") || 0) > MAX_FILE) return new Response("too big\n", { status: 413 });
    if (this.sql.exec("SELECT 1 FROM files WHERE id = ?", id).toArray().length) return new Response("exists\n", { status: 409 });
    if (!request.body) return new Response("empty\n", { status: 400 });
    const drop = () => this.sql.exec("DELETE FROM pieces WHERE fid = ?", id);
    drop();
    let n = 0, size = 0, parts = [], have = 0;
    // Writes exactly `len` bytes from the front of the buffered parts as one piece.
    const flush = (len) => {
      const buf = new Uint8Array(len);
      let o = 0;
      while (o < len) {
        const p = parts[0], take = Math.min(p.byteLength, len - o);
        buf.set(p.subarray(0, take), o); o += take;
        if (take === p.byteLength) parts.shift(); else parts[0] = p.subarray(take);
      }
      have -= len;
      this.sql.exec("INSERT INTO pieces (fid, n, data) VALUES (?, ?, ?)", id, n++, buf.buffer);
    };
    try {
      const reader = request.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_FILE) { drop(); return new Response("too big\n", { status: 413 }); }
        parts.push(value); have += value.byteLength;
        while (have >= PIECE) flush(PIECE);
      }
      if (have) flush(have);
    } catch (e) {
      drop();
      return new Response("upload failed\n", { status: 400 });
    }
    if (!size) { drop(); return new Response("empty\n", { status: 400 }); }
    this.sql.exec("INSERT INTO files (id, ts, size, pieces) VALUES (?, ?, ?, ?)", id, Date.now(), size, n);
    this.evictFiles();
    await this.scheduleExpiry();
    return Response.json({ id, size });
  }

  getFile(id) {
    const f = this.sql.exec("SELECT ts, size, pieces FROM files WHERE id = ?", id).toArray()[0];
    if (!f || Date.now() - f.ts >= FILE_TTL) return new Response("gone\n", { status: 404 });
    const sql = this.sql;
    let n = 0;
    const body = new ReadableStream({
      pull(c) {
        if (n >= f.pieces) { c.close(); return; }
        const r = sql.exec("SELECT data FROM pieces WHERE fid = ? AND n = ?", id, n++).toArray()[0];
        if (!r) { c.error(new Error("missing piece")); return; }
        c.enqueue(new Uint8Array(r.data));
      },
    });
    return new Response(body, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(f.size),
        // Ciphertext never changes, so the browser can keep it.
        "Cache-Control": "private, max-age=31536000, immutable",
      },
    });
  }

  deleteFile(id) {
    this.sql.exec("DELETE FROM pieces WHERE fid = ?", id);
    this.sql.exec("DELETE FROM files WHERE id = ?", id);
  }

  // One alarm per room, set for the next file to expire.
  async scheduleExpiry() {
    const next = this.sql.exec("SELECT MIN(ts) AS t FROM files").one().t;
    if (next == null) { await this.ctx.storage.deleteAlarm(); return; }
    await this.ctx.storage.setAlarm(next + FILE_TTL);
  }

  async alarm() {
    const cutoff = Date.now() - FILE_TTL;
    for (const f of this.sql.exec("SELECT id FROM files WHERE ts <= ?", cutoff).toArray()) this.deleteFile(f.id);
    await this.scheduleExpiry();
  }

  evictFiles() {
    let total = this.sql.exec("SELECT COALESCE(SUM(size), 0) AS s FROM files").one().s;
    if (total <= FILE_CAP) return;
    for (const f of this.sql.exec("SELECT id, size FROM files ORDER BY ts ASC").toArray()) {
      if (total <= FILE_CAP) break;
      this.deleteFile(f.id);
      total -= f.size;
    }
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== "string" || message.length > MAX_FRAME) return;
    let m;
    try { m = clean(JSON.parse(message)); } catch { return; }
    if (!m) return;

    if (m.type === "auth") {
      this.sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('auth', ?)", m.h);
      return;
    }
    if (m.type === "clear") return this.clearRoom(ws, m);
    this.store(m);
  }

  // Wipes every message and file, for everyone. Only members holding the room key can do it.
  async clearRoom(ws, m) {
    const row = this.sql.exec("SELECT v FROM meta WHERE k = 'auth'").toArray()[0];
    if (!row || row.v !== (await sha256hex(m.proof))) {
      try { ws.send(JSON.stringify({ type: "error", code: "clear-denied" })); } catch {}
      return;
    }
    this.sql.exec("DELETE FROM events");
    this.sql.exec("DELETE FROM pieces");
    this.sql.exec("DELETE FROM files");
    await this.ctx.storage.deleteAlarm();
    const ts = Date.now();
    const ev = { type: "clear", by: m.by };
    const id = this.sql.exec("INSERT INTO events (ts, data) VALUES (?, ?) RETURNING id", ts, JSON.stringify(ev)).one().id;
    const out = JSON.stringify({ type: "cleared", event: { id, ts, ...ev } });
    for (const s of this.ctx.getWebSockets()) {
      try { s.send(out); } catch {}
    }
  }

  store(m) {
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
