const express = require("express");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const app = express();
app.use(express.json({ limit: "32kb" }));

const PORT = Number(process.env.PORT || 3000);
const DB_PATH = path.join(__dirname, "..", "data", "database.json");
const sessions = new Map();
const rooms = new Map();

function readDb() {
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
    return { accounts: Array.isArray(parsed.accounts) ? parsed.accounts : [] };
  } catch {
    return { accounts: [] };
  }
}
function writeDb(db) {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}
function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}
function publicAccount(account) {
  return { id: account.id, username: account.username, level: account.level || 1 };
}
function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const userId = sessions.get(token);
  if (!userId) return res.status(401).json({ error: "Unauthorized" });
  const account = readDb().accounts.find((item) => item.id === userId);
  if (!account) return res.status(401).json({ error: "Session expired" });
  req.account = account;
  req.token = token;
  next();
}

app.get("/health", (_req, res) => res.json({ ok: true, service: "local-prototype" }));
app.get("/config", (_req, res) => {
  res.json({
    serverName: "FF-2018-OLD Local Prototype",
    mode: "independent-prototype",
    features: ["accounts", "profile", "lobby", "rooms"]
  });
});

app.post("/auth/register", (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
    return res.status(400).json({ error: "Username must be 3-20 letters, numbers, or underscores" });
  if (password.length < 8 || password.length > 128)
    return res.status(400).json({ error: "Password must be 8-128 characters" });

  const db = readDb();
  if (db.accounts.some((item) => item.username.toLowerCase() === username.toLowerCase()))
    return res.status(409).json({ error: "Username already exists" });

  const salt = crypto.randomBytes(16).toString("hex");
  const account = {
    id: crypto.randomUUID(),
    username,
    salt,
    passwordHash: hashPassword(password, salt),
    level: 1,
    createdAt: new Date().toISOString()
  };
  db.accounts.push(account);
  writeDb(db);
  const token = makeToken();
  sessions.set(token, account.id);
  res.status(201).json({ token, profile: publicAccount(account) });
});

app.post("/auth/login", (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const account = readDb().accounts.find((item) => item.username.toLowerCase() === username.toLowerCase());
  if (!account || hashPassword(password, account.salt) !== account.passwordHash)
    return res.status(401).json({ error: "Invalid username or password" });
  const token = makeToken();
  sessions.set(token, account.id);
  res.json({ token, profile: publicAccount(account) });
});

app.get("/profile", requireAuth, (req, res) => res.json(publicAccount(req.account)));
app.post("/auth/logout", requireAuth, (req, res) => {
  sessions.delete(req.token);
  res.json({ ok: true });
});
app.get("/lobby", requireAuth, (_req, res) => {
  res.json({ onlinePlayers: sessions.size, rooms: [...rooms.values()] });
});
app.post("/rooms", requireAuth, (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 30) || "Room";
  const room = {
    id: crypto.randomUUID(),
    name,
    hostId: req.account.id,
    players: [publicAccount(req.account)],
    maxPlayers: 4
  };
  rooms.set(room.id, room);
  res.status(201).json(room);
});
app.post("/rooms/:id/join", requireAuth, (req, res) => {
  const room = rooms.get(req.params.id);
  if (!room) return res.status(404).json({ error: "Room not found" });
  if (room.players.some((player) => player.id === req.account.id))
    return res.json(room);
  if (room.players.length >= room.maxPlayers)
    return res.status(409).json({ error: "Room is full" });
  room.players.push(publicAccount(req.account));
  res.json(room);
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(400).json({ error: "Invalid request" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Local prototype server listening on port ${PORT}`);
});
