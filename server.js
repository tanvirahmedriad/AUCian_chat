require("dotenv").config();
const crypto = require("crypto");
const path = require("path");
const http = require("http");
const express = require("express");
const { Server } = require("socket.io");
const { Pool } = require("pg");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = Number(process.env.PORT || 4000);
const DATABASE_URL = String(process.env.DATABASE_URL || "").trim();

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl:
    DATABASE_URL.includes("localhost") || DATABASE_URL.includes("127.0.0.1")
      ? false
      : { rejectUnauthorized: false },
});

app.use(express.json({ limit: "256kb" }));
app.use(express.static(path.join(__dirname, "public")));

const DEFAULT_SETTINGS = {
  chat_enabled: true,
  maintenance_mode: false,
  show_community: true,
  community_url: "https://example.com",
  allow_slang: false,
  allow_links: false,
  allow_phones: false,
};

let settings = { ...DEFAULT_SETTINGS };

function sha256(v) {
  return crypto
    .createHash("sha256")
    .update(String(v || "").trim())
    .digest("hex")
    .toLowerCase();
}

function timingSafeEqualHex(aHex, bHex) {
  if (!aHex || !bHex || aHex.length !== bHex.length) return false;
  const a = Buffer.from(aHex, "hex");
  const b = Buffer.from(bHex, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifyHostPassword(pass) {
  const cleanPass = String(pass || "").trim();
  if (!cleanPass) return false;

  const expectedHash = String(process.env.HOST_PASSWORD_HASH || "")
    .trim()
    .toLowerCase();
  const expectedPlain = String(process.env.HOST_PASSWORD || "").trim();

  const hashOk =
    expectedHash.length === 64 && timingSafeEqualHex(sha256(cleanPass), expectedHash);
  const plainOk = Boolean(expectedPlain) && cleanPass === expectedPlain;

  return hashOk || plainOk;
}

function requireHost(req, res, next) {
  const pass =
    req.headers["x-host-password"] ||
    (req.body && req.body.password) ||
    "";

  if (!verifyHostPassword(pass)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS host_settings (
      id INTEGER PRIMARY KEY,
      data JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    INSERT INTO host_settings (id, data)
    VALUES (1, '{}'::jsonb)
    ON CONFLICT (id) DO NOTHING;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS moderation_logs (
      id SERIAL PRIMARY KEY,
      rule TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      socket_id TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS chat_archives (
      id SERIAL PRIMARY KEY,
      summary TEXT NOT NULL DEFAULT 'Anonymous Session',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS chat_messages (
      id SERIAL PRIMARY KEY,
      archive_id INTEGER REFERENCES chat_archives(id) ON DELETE CASCADE,
      sender_nick TEXT NOT NULL DEFAULT 'Anonymous',
      message_text TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}

async function loadSettings() {
  try {
    const r = await pool.query("SELECT data FROM host_settings WHERE id = 1");
    if (r.rows[0]?.data && typeof r.rows[0].data === "object") {
      settings = { ...DEFAULT_SETTINGS, ...r.rows[0].data };
    }
  } catch (e) {
    console.error("DB load warning:", e.message);
  }
}

function normalizeShortSlang(input) {
  return String(input || "")
    .toLowerCase()
    .replace(/[@]/g, "a")
    .replace(/[3]/g, "e")
    .replace(/[1!|]/g, "i")
    .replace(/[0]/g, "o")
    .replace(/[$5]/g, "s")
    .replace(/[^a-z0-9\u0980-\u09ff\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

const SLANG_PATTERNS = [
  // Short-form / initialism slang (exact word match)
  /\b(?:bc|mc|kp|bs|khanki magi|stfu|gtfo|kys|mf|mfs|smh|ngl|fuck|dick|bitch|suck|shawwa|abal|bhenchod|madarchod|chod|choda|chutiya|lund|gandu|randi|harami|kuttar|baler|খানকি|মাগি|চোদা|চোদন|বাঞ্চোত|মাদারচোদ|হারামি|কুত্তার|বেশ্যা|বাল|গু|magi|gay|lewra|madari|bessha|porn|noti)\b/i
];

function checkModeration(text) {
  const raw = String(text || "");
  const clean = normalizeShortSlang(raw);

  if (
    !settings.allow_links &&
    /(https?:\/\/|www\.|\b[a-z0-9-]+\.(com|net|org|io|gg|me|xyz|bd)\b)/i.test(raw)
  ) {
    return "LINKS";
  }
  if (!settings.allow_phones && /(\+?\d[\d\s\-]{7,}\d)/.test(raw)) {
    return "PHONE";
  }
  if (
    !settings.allow_slang &&
    SLANG_PATTERNS.some((rx) => rx.test(clean) || rx.test(raw))
  ) {
    return "SLANG";
  }
  return null;
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    const expectedHash = String(process.env.HOST_PASSWORD_HASH || "").trim();
    const expectedPlain = String(process.env.HOST_PASSWORD || "").trim();
    res.json({
      ok: true,
      db: "connected",
      hashConfigured: expectedHash.length === 64 || Boolean(expectedPlain),
      settings,
    });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

app.post("/api/host/login", (req, res) => {
  const pass =
    req.headers["x-host-password"] ||
    (req.body && req.body.password) ||
    "";

  if (!verifyHostPassword(pass)) {
    return res.status(401).json({ ok: false, error: "Wrong host password." });
  }
  return res.json({ ok: true });
});

app.get("/api/host/overview", requireHost, async (_req, res) => {
  try {
    const [logs, archives] = await Promise.all([
      pool.query("SELECT * FROM moderation_logs ORDER BY id DESC LIMIT 50"),
      pool.query("SELECT * FROM chat_archives ORDER BY id DESC LIMIT 30"),
    ]);
    res.json({ settings, logs: logs.rows, archives: archives.rows });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get("/api/host/messages/:archiveId", requireHost, async (req, res) => {
  const archiveId = Number(req.params.archiveId);
  if (!Number.isInteger(archiveId) || archiveId <= 0) {
    return res.status(400).json({ error: "Invalid archive ID" });
  }

  try {
    const result = await pool.query(
      `SELECT id, archive_id, sender_nick, message_text, created_at
       FROM chat_messages
       WHERE archive_id = $1
       ORDER BY id ASC`,
      [archiveId]
    );
    res.json({ messages: result.rows });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post("/api/host/settings", requireHost, async (req, res) => {
  const next = {
    chat_enabled: Boolean(req.body?.chat_enabled),
    maintenance_mode: Boolean(req.body?.maintenance_mode),
    show_community: Boolean(req.body?.show_community),
    community_url:
      String(req.body?.community_url || "https://example.com").trim() ||
      "https://example.com",
    allow_slang: Boolean(req.body?.allow_slang),
    allow_links: Boolean(req.body?.allow_links),
    allow_phones: Boolean(req.body?.allow_phones),
  };

  try {
    const r = await pool.query(
      `UPDATE host_settings
       SET data = $1::jsonb, updated_at = NOW()
       WHERE id = 1
       RETURNING data`,
      [JSON.stringify(next)]
    );
    settings = { ...DEFAULT_SETTINGS, ...(r.rows[0]?.data || next) };
  } catch (e) {
    console.error("Settings save warning:", e.message);
    settings = { ...next };
  }

  io.emit("settingsUpdate", settings);
  if (settings.maintenance_mode || !settings.chat_enabled) {
    io.emit("forceDisconnect", "Chat paused by Host.");
  }
  res.json({ ok: true, settings });
});

const users = new Map();
const queue = [];

function emitStats() {
  let paired = 0;
  for (const u of users.values()) if (u.partnerId) paired++;
  io.emit("statsUpdate", {
    online: io.engine.clientsCount,
    inChat: Math.floor(paired / 2),
  });
}

function unqueue(id) {
  const i = queue.indexOf(id);
  if (i !== -1) queue.splice(i, 1);
}

function unpair(id, notify = true) {
  const u = users.get(id);
  if (!u || !u.partnerId) return;
  const pId = u.partnerId;
  u.partnerId = null;
  u.archiveId = null;
  const p = users.get(pId);
  if (p) {
    p.partnerId = null;
    p.archiveId = null;
    if (notify) io.to(pId).emit("partnerLeft");
  }
  emitStats();
}

async function match(id) {
  if (!settings.chat_enabled || settings.maintenance_mode) {
    return io.to(id).emit("forceDisconnect", "Chat paused by Host.");
  }

  const me = users.get(id);
  if (!me || me.partnerId) return;

  unqueue(id);

  while (queue.length > 0) {
    const peerId = queue.shift();
    if (!peerId || peerId === id) continue;

    const peer = users.get(peerId);
    const peerSocket = io.sockets.sockets.get(peerId);
    if (!peer || !peerSocket || !peerSocket.connected || peer.partnerId) {
      continue;
    }

    me.partnerId = peerId;
    peer.partnerId = id;

    let archiveId = null;
    try {
      const arch = await pool.query(
        "INSERT INTO chat_archives (summary) VALUES ($1) RETURNING id",
        ["Anonymous Session"]
      );
      archiveId = arch.rows[0]?.id ?? null;
    } catch (e) {
      console.error("Archive insert warning:", e.message);
    }

    me.archiveId = archiveId;
    peer.archiveId = archiveId;

    io.to(id).emit("matched");
    io.to(peerId).emit("matched");
    emitStats();
    return;
  }

  queue.push(id);
}

io.on("connection", (socket) => {
  users.set(socket.id, { profile: null, partnerId: null, archiveId: null });
  socket.emit("settingsUpdate", settings);
  emitStats();

  socket.on("findStranger", (profile) => {
    const u = users.get(socket.id);
    if (!u) return;
    u.profile = {
      nick: String(profile?.nick || "Stranger").slice(0, 24),
      year: String(profile?.year || ""),
      area: String(profile?.area || ""),
    };
    unpair(socket.id, true);
    match(socket.id);
  });

  socket.on("nextStranger", () => {
    unpair(socket.id, true);
    match(socket.id);
  });

  socket.on("endChat", () => {
    unqueue(socket.id);
    unpair(socket.id, true);
  });

  socket.on("reportStranger", () => {
    const u = users.get(socket.id);
    pool
      .query(
        "INSERT INTO moderation_logs (rule, detail, socket_id) VALUES ($1,$2,$3)",
        ["REPORT", `Partner: ${u?.partnerId || "none"}`, socket.id]
      )
      .catch((e) => console.error("Report log error:", e.message));
    unqueue(socket.id);
    unpair(socket.id, true);
  });

  socket.on("chatMessage", (payload) => {
    const u = users.get(socket.id);
    if (!u?.partnerId) return;
    const text = String(payload?.text || "").trim().slice(0, 1000);
    if (!text) return;

    const rule = checkModeration(text);
    if (rule) {
      const warningText = `${rule} detected! Chat closed & finding a new stranger...`;

      socket.emit("messageBlocked", warningText);
      pool
        .query(
          "INSERT INTO moderation_logs (rule, detail, socket_id) VALUES ($1,$2,$3)",
          [rule, text.slice(0, 120), socket.id]
        )
        .catch((e) => console.error("Moderation log error:", e.message));

      const partnerId = u.partnerId;
      unpair(socket.id, true);
      if (partnerId && users.has(partnerId)) {
        io.to(partnerId).emit("partnerLeft");
      }

      socket.emit("forceNewChat", warningText);
      match(socket.id);
      return;
    }

    io.to(u.partnerId).emit("chatMessage", { text });

    if (u.archiveId) {
      pool
        .query(
          "INSERT INTO chat_messages (archive_id, sender_nick, message_text) VALUES ($1,$2,$3)",
          [u.archiveId, u.profile?.nick || "Anonymous", text]
        )
        .catch((e) => console.error("Archive msg error:", e.message));
    }
  });

  socket.on("disconnect", () => {
    unqueue(socket.id);
    unpair(socket.id, true);
    users.delete(socket.id);
    emitStats();
  });
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initDb()
  .catch((e) => console.error("DB init warning:", e.message))
  .finally(() => {
    loadSettings().finally(() => {
      server.listen(PORT, () =>
        console.log(`AUCIAN (PG) running on http://localhost:${PORT}`)
      );
    });
  });
