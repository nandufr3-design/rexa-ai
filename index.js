const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });

const normUser = (u) => String(u || "").trim().replace(/\s+/g, " ").toLowerCase();

async function sha256Hex(input) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(bytes = 24) {
  const arr = crypto.getRandomValues(new Uint8Array(bytes));
  return [...arr].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: new TextEncoder().encode(saltHex), iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function parseCookie(req, name) {
  const raw = req.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return "";
}

function sessionCookie(token, maxAge = 60 * 60 * 24 * 14) {
  return `rexa_sid=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function getSessionUser(request, env) {
  const token = parseCookie(request, "rexa_sid");
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  return env.DB.prepare(
    `SELECT u.id, u.username, u.username_norm
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  ).bind(tokenHash, Date.now()).first();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/auth/signup" && request.method === "POST") {
      const { username, password } = await request.json().catch(() => ({}));
      const clean = String(username || "").trim().replace(/\s+/g, " ");
      const key = normUser(clean);
      if (!key || String(password || "").length < 4) {
        return json({ error: "Username required and password must be 4+ chars." }, 400);
      }
      const existing = await env.DB.prepare("SELECT id FROM users WHERE username_norm = ?").bind(key).first();
      if (existing) return json({ error: "Username already taken." }, 409);

      const userId = crypto.randomUUID();
      const salt = randomHex(16);
      const passHash = await hashPassword(password, salt);
      await env.DB.prepare(
        "INSERT INTO users (id, username, username_norm, pass_hash, pass_salt, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).bind(userId, clean, key, passHash, salt, Date.now()).run();

      const sid = randomHex(24);
      await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(await sha256Hex(sid), userId, Date.now() + 14 * 86400e3).run();

      return json({ ok: true, username: clean }, 201, { "Set-Cookie": sessionCookie(sid) });
    }

    if (path === "/api/auth/login" && request.method === "POST") {
      const { username, password } = await request.json().catch(() => ({}));
      const user = await env.DB.prepare(
        "SELECT id, username, pass_hash, pass_salt FROM users WHERE username_norm = ?"
      ).bind(normUser(username)).first();
      if (!user) return json({ error: "Invalid username or password." }, 401);

      const candidate = await hashPassword(String(password || ""), user.pass_salt);
      if (candidate !== user.pass_hash) return json({ error: "Invalid username or password." }, 401);

      const sid = randomHex(24);
      await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .bind(await sha256Hex(sid), user.id, Date.now() + 14 * 86400e3).run();

      return json({ ok: true, username: user.username }, 200, { "Set-Cookie": sessionCookie(sid) });
    }

    if (path === "/api/auth/me") {
      const user = await getSessionUser(request, env);
      return json({ authenticated: Boolean(user), username: user ? user.username : null });
    }

    if (path === "/api/auth/logout" && request.method === "POST") {
      const token = parseCookie(request, "rexa_sid");
      if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
    }

    if (path === "/api/vault") {
      const user = await getSessionUser(request, env);
      if (!user) return json({ error: "Unauthorized" }, 401);
      if (request.method === "GET") {
        const row = await env.DB.prepare("SELECT vault_json FROM vaults WHERE user_id = ?").bind(user.id).first();
        return json({ vault: row ? JSON.parse(row.vault_json) : null });
      }
      if (request.method === "PUT") {
        const body = await request.json().catch(() => ({}));
        await env.DB.prepare(
          `INSERT INTO vaults (user_id, vault_json, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(user_id) DO UPDATE SET vault_json = excluded.vault_json, updated_at = excluded.updated_at`
        ).bind(user.id, JSON.stringify(body.vault || {}), Date.now()).run();
        return json({ ok: true });
      }
    }

    return env.ASSETS.fetch(request);
  },
};
