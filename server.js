
"use strict";

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const ftp = require("basic-ftp");

const crypto = require("crypto");
const dns = require("dns").promises;
const net = require("net");
const path = require("path");
const { Readable, Writable } = require("stream");

// --------------------------------------------------
// Configuration
// --------------------------------------------------

const app = express();

const PORT = Number(process.env.PORT) || 3000;
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PRODUCTION = NODE_ENV === "production";

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

const MAX_UPLOAD_SIZE = 25 * 1024 * 1024;
const MAX_TEXT_FILE_SIZE = 2 * 1024 * 1024;

if (!ADMIN_PASSWORD) {
  throw new Error("ADMIN_PASSWORD environment variable is required.");
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must contain at least 32 characters.");
}

app.disable("x-powered-by");

app.set(
  "trust proxy",
  process.env.TRUST_PROXY === "1" ? 1 : false
);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));

app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: false, limit: "2mb" }));

app.use(session({
  name: "ftp_manager_session",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: IS_PRODUCTION,
    sameSite: "lax",
    maxAge: 12 * 60 * 60 * 1000
  }
}));

// --------------------------------------------------
// Rate limiting
// --------------------------------------------------

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "تعداد تلاش‌های ورود بیش از حد مجاز است."
  }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "تعداد درخواست‌ها بیش از حد مجاز است."
  }
});

app.use("/api", apiLimiter);

// --------------------------------------------------
// FTP connections
// One FTP connection per session
// --------------------------------------------------

const ftpConnections = new Map();

function getConnection(req) {
  const client = ftpConnections.get(req.sessionID);

  if (!client) {
    throw new Error("اتصال FTP برقرار نیست.");
  }

  return client;
}

async function closeConnection(sessionId) {
  const client = ftpConnections.get(sessionId);

  if (client) {
    ftpConnections.delete(sessionId);

    try {
      client.close();
    } catch (_) {
      // Connection already closed.
    }
  }
}

function requireLogin(req, res, next) {
  if (!req.session.authenticated) {
    return res.status(401).json({
      error: "ابتدا وارد پنل شوید."
    });
  }

  next();
}

function requireFTP(req, res, next) {
  try {
    req.ftp = getConnection(req);
    next();
  } catch (error) {
    res.status(409).json({
      error: error.message
    });
  }
}

// --------------------------------------------------
// CSRF protection
// --------------------------------------------------

function createCsrfToken() {
  return crypto.randomBytes(32).toString("hex");
}

function csrfProtection(req, res, next) {
  if (req.method === "GET" || req.method === "HEAD") {
    return next();
  }

  const supplied = req.get("X-CSRF-Token");
  const expected = req.session.csrfToken;

  if (
    typeof supplied !== "string" ||
    typeof expected !== "string"
  ) {
    return res.status(403).json({
      error: "درخواست معتبر نیست. صفحه را دوباره بارگذاری کنید."
    });
  }

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return res.status(403).json({
      error: "توکن امنیتی نامعتبر است."
    });
  }

  next();
}

app.use("/api", csrfProtection);

// --------------------------------------------------
// Host validation / SSRF protection
// --------------------------------------------------

function isPrivateIPv4(address) {
  const parts = address.split(".").map(Number);

  if (
    parts.length !== 4 ||
    parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)
  ) {
    return true;
  }

  const [a, b] = parts;

  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 192 && b === 88)
  );
}

function isPrivateIPv6(address) {
  const ip = address.toLowerCase();

  if (
    ip === "::" ||
    ip === "::1" ||
    ip.startsWith("fc") ||
    ip.startsWith("fd") ||
    ip.startsWith("fe8") ||
    ip.startsWith("fe9") ||
    ip.startsWith("fea") ||
    ip.startsWith("feb")
  ) {
    return true;
  }

  if (ip.startsWith("::ffff:")) {
    const mapped = ip.substring(7);

    if (net.isIPv4(mapped)) {
      return isPrivateIPv4(mapped);
    }
  }

  return false;
}

async function validateHost(host) {
  if (
    typeof host !== "string" ||
    !host.trim() ||
    host.length > 253
  ) {
    throw new Error("آدرس سرور معتبر نیست.");
  }

  host = host.trim().replace(/\.$/, "");

  if (
    /[\s\/\\@?#\r\n\0]/.test(host)
  ) {
    throw new Error("نام میزبان معتبر نیست.");
  }

  if (host.toLowerCase() === "localhost") {
    throw new Error("اتصال به localhost مجاز نیست.");
  }

  const ipVersion = net.isIP(host);

  if (ipVersion === 4 && isPrivateIPv4(host)) {
    throw new Error("اتصال به IP خصوصی یا محلی مجاز نیست.");
  }

  if (ipVersion === 6 && isPrivateIPv6(host)) {
    throw new Error("اتصال به IP خصوصی یا محلی مجاز نیست.");
  }

  if (ipVersion) {
    return host;
  }

  if (
    !/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$/.test(host)
  ) {
    throw new Error("نام دامنه معتبر نیست.");
  }

  let addresses;

  try {
    addresses = await dns.lookup(host, {
      all: true,
      verbatim: true
    });
  } catch (_) {
    throw new Error("امکان شناسایی آدرس سرور وجود ندارد.");
  }

  if (!addresses.length) {
    throw new Error("دامنه به IP معتبری اشاره نمی‌کند.");
  }

  for (const entry of addresses) {
    if (
      (entry.family === 4 && isPrivateIPv4(entry.address)) ||
      (entry.family === 6 && isPrivateIPv6(entry.address))
    ) {
      throw new Error("دامنه به IP خصوصی یا محلی اشاره می‌کند.");
    }
  }

  return host;
}

// --------------------------------------------------
// Remote path validation
// --------------------------------------------------

function safePath(value) {
  if (typeof value !== "string") {
    throw new Error("مسیر فایل معتبر نیست.");
  }

  if (
    value.length > 2048 ||
    /[\0\r\n\\]/.test(value)
  ) {
    throw new Error("مسیر فایل نامعتبر است.");
  }

  const parts = value.split("/");

  if (parts.some(part => part === "..")) {
    throw new Error("استفاده از مسیر والد مجاز نیست.");
  }

  const normalized = path.posix.normalize(
    value.startsWith("/") ? value : `/${value}`
  );

  return normalized;
}

function safeName(value) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value === "." ||
    value === ".." ||
    value.length > 255 ||
    /[\/\\\0\r\n]/.test(value)
  ) {
    throw new Error("نام فایل یا پوشه معتبر نیست.");
  }

  return value;
}

function isDirectory(item) {
  return item.type === 2 || item.isDirectory === true;
}

function getPermissions(item) {
  if (typeof item.permissions === "string") {
    return item.permissions;
  }

  return "";
}

function publicFileInfo(item) {
  return {
    name: item.name,
    isDirectory: isDirectory(item),
    size: item.size || 0,
    modifiedAt: item.modifiedAt || null,
    permissions: getPermissions(item)
  };
}

// --------------------------------------------------
// Health check
// --------------------------------------------------

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    service: "ftp-web-manager"
  });
});

// --------------------------------------------------
// Session API
// --------------------------------------------------

app.get("/api/session", (req, res) => {
  if (!req.session.csrfToken) {
    req.session.csrfToken = createCsrfToken();
  }

  res.json({
    authenticated: Boolean(req.session.authenticated),
    connected: ftpConnections.has(req.sessionID),
    csrfToken: req.session.csrfToken
  });
});

// --------------------------------------------------
// Login
// --------------------------------------------------

app.post("/api/login", loginLimiter, (req, res, next) => {
  const password = req.body?.password;

  if (typeof password !== "string") {
    return res.status(400).json({
      error: "رمز عبور وارد نشده است."
    });
  }

  const supplied = Buffer.from(password);
  const expected = Buffer.from(ADMIN_PASSWORD);

  if (
    supplied.length !== expected.length ||
    !crypto.timingSafeEqual(supplied, expected)
  ) {
    return res.status(401).json({
      error: "رمز عبور اشتباه است."
    });
  }

  req.session.regenerate((error) => {
    if (error) return next(error);

    req.session.authenticated = true;
    req.session.csrfToken = createCsrfToken();

    req.session.save((saveError) => {
      if (saveError) return next(saveError);

      res.json({
        success: true,
        csrfToken: req.session.csrfToken
      });
    });
  });
});

// --------------------------------------------------
// Logout
// --------------------------------------------------

app.post("/api/logout", requireLogin, async (req, res, next) => {
  const sessionId = req.sessionID;

  await closeConnection(sessionId);

  req.session.destroy((error) => {
    if (error) return next(error);

    res.clearCookie("ftp_manager_session", {
      httpOnly: true,
      secure: IS_PRODUCTION,
      sameSite: "lax"
    });

    res.json({
      success: true
    });
  });
});

// --------------------------------------------------
// FTP connection
// --------------------------------------------------

app.post("/api/connect", requireLogin, async (req, res) => {
  let client;

  try {
    if (ftpConnections.has(req.sessionID)) {
      return res.status(409).json({
        error: "در این نشست یک اتصال FTP فعال وجود دارد."
      });
    }

    const {
      host,
      username,
      password,
      port,
      secure
    } = req.body || {};

    if (
      typeof username !== "string" ||
      !username.trim() ||
      typeof password !== "string" ||
      !password ||
      !Number.isInteger(Number(port)) ||
      Number(port) < 1 ||
      Number(port) > 65535 ||
      typeof secure !== "boolean"
    ) {
      return res.status(400).json({
        error: "اطلاعات اتصال FTP معتبر نیست."
      });
    }

    const validatedHost = await validateHost(host);

    client = new ftp.Client(15000);
    client.ftp.verbose = false;

    await client.access({
      host: validatedHost,
      user: username.trim(),
      password,
      port: Number(port),
      secure,
      secureOptions: {
        rejectUnauthorized: true
      }
    });

    ftpConnections.set(req.sessionID, client);

    res.json({
      success: true,
      message: "اتصال برقرار شد."
    });
  } catch (error) {
    if (client) {
      try {
        client.close();
      } catch (_) {}
    }

    res.status(400).json({
      error: error.message || "اتصال FTP برقرار نشد."
    });
  }
});

// --------------------------------------------------
// Disconnect
// --------------------------------------------------

app.post("/api/disconnect", requireLogin, async (req, res) => {
  await closeConnection(req.sessionID);

  res.json({
    success: true
  });
});

// --------------------------------------------------
// List directory
// --------------------------------------------------

app.get("/api/list", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.query.path || "/");

    const items = await req.ftp.list(remotePath);

    const entries = items
      .filter(item => item.name !== "." && item.name !== "..")
      .map(publicFileInfo);

    res.json({
      path: remotePath,
      entries
    });
  } catch (error) {
    res.status(400).json({
      error: error.message || "دریافت فهرست فایل‌ها ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Create directory
// --------------------------------------------------

app.post("/api/mkdir", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);

    await req.ftp.ensureDir(remotePath);
    await req.ftp.cd("/");

    res.json({ success: true });
  } catch (error) {
    res.status(400).json({
      error: error.message || "ساخت پوشه ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Create empty file
// --------------------------------------------------

app.post("/api/create-file", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);

    const buffer = Buffer.alloc(0);

    await req.ftp.uploadFrom(
      Readable.from([buffer]),
      remotePath
    );

    res.json({ success: true });
  } catch (error) {
    res.status(400).json({
      error: error.message || "ساخت فایل ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Rename
// --------------------------------------------------

app.post("/api/rename", requireLogin, requireFTP, async (req, res) => {
  try {
    const oldPath = safePath(req.body.oldPath);
    const newPath = safePath(req.body.newPath);

    if (oldPath === "/" || newPath === "/") {
      throw new Error("تغییر نام مسیر اصلی مجاز نیست.");
    }

    if (oldPath === newPath) {
      throw new Error("نام جدید با نام قبلی یکسان است.");
    }

    await req.ftp.rename(oldPath, newPath);

    res.json({ success: true });
  } catch (error) {
    res.status(400).json({
      error: error.message || "تغییر نام ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Delete file or empty directory
// --------------------------------------------------

app.post("/api/delete", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);

    if (remotePath === "/") {
      throw new Error("حذف مسیر اصلی مجاز نیست.");
    }

    const parent = path.posix.dirname(remotePath);
    const name = path.posix.basename(remotePath);

    const items = await req.ftp.list(parent);

    const item = items.find(entry => entry.name === name);

    if (!item) {
      throw new Error("فایل یا پوشه پیدا نشد.");
    }

    if (isDirectory(item)) {
      const children = await req.ftp.list(remotePath);

      const actualChildren = children.filter(
        entry => entry.name !== "." && entry.name !== ".."
      );

      if (actualChildren.length > 0) {
        throw new Error(
          "پوشه خالی نیست. ابتدا محتویات آن را حذف کنید."
        );
      }

      await req.ftp.removeDir(remotePath);
    } else {
      await req.ftp.remove(remotePath);
    }

    res.json({ success: true });
  } catch (error) {
    res.status(400).json({
      error: error.message || "حذف ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Change permissions
// --------------------------------------------------

app.post("/api/chmod", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    const mode = String(req.body.mode || "");

    if (remotePath === "/") {
      throw new Error("تغییر دسترسی مسیر اصلی مجاز نیست.");
    }

    if (!/^[0-7]{3,4}$/.test(mode)) {
      throw new Error("Permission باید عدد اکتال معتبر باشد.");
    }

    await req.ftp.send(
      `SITE CHMOD ${mode} ${remotePath}`
    );

    res.json({ success: true });
  } catch (error) {
    res.status(400).json({
      error: error.message || "تغییر Permission ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Read text file
// --------------------------------------------------

app.get("/api/read", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.query.path);

    if (remotePath === "/") {
      throw new Error("مسیر فایل معتبر نیست.");
    }

    const chunks = [];
    let totalSize = 0;

    const writable = new Writable({
      write(chunk, encoding, callback) {
        totalSize += chunk.length;

        if (totalSize > MAX_TEXT_FILE_SIZE) {
          return callback(
            new Error("حجم فایل برای ویرایش بیش از حد مجاز است.")
          );
        }

        chunks.push(Buffer.from(chunk));
        callback();
      }
    });

    await req.ftp.downloadTo(writable, remotePath);

    const content = Buffer.concat(chunks).toString("utf8");

    res.json({
      path: remotePath,
      content
    });
  } catch (error) {
    res.status(400).json({
      error: error.message || "خواندن فایل ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Save text file
// --------------------------------------------------

app.post("/api/save", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    const content = req.body.content;

    if (remotePath === "/") {
      throw new Error("مسیر فایل معتبر نیست.");
    }

    if (typeof content !== "string") {
      throw new Error("محتوای فایل معتبر نیست.");
    }

    const buffer = Buffer.from(content, "utf8");

    if (buffer.length > MAX_TEXT_FILE_SIZE) {
      throw new Error("حجم فایل بیش از حد مجاز است.");
    }

    await req.ftp.uploadFrom(
      Readable.from([buffer]),
      remotePath
    );

    res.json({ success: true });
  } catch (error) {
    res.status(400).json({
      error: error.message || "ذخیره فایل ناموفق بود."
    });
  }
});

// --------------------------------------------------
// Upload
// --------------------------------------------------

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_SIZE,
    files: 1
  }
});

app.post(
  "/api/upload",
  requireLogin,
  requireFTP,
  upload.single("file"),
  async (req, res) => {
    try {
      if (!req.file) {
        throw new Error("فایلی برای آپلود انتخاب نشده است.");
      }

      const directory = safePath(req.body.path || "/");
      const filename = safeName(req.file.originalname);

      const remotePath = safePath(
        path.posix.join(directory, filename)
      );

      await req.ftp.uploadFrom(
        Readable.from([req.file.buffer]),
        remotePath
      );

      res.json({
        success: true,
        filename
      });
    } catch (error) {
      res.status(400).json({
        error: error.message || "آپلود فایل ناموفق بود."
      });
    }
  }
);

// --------------------------------------------------
// Download
// --------------------------------------------------

app.get("/api/download", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.query.path);

    if (remotePath === "/") {
      throw new Error("مسیر فایل معتبر نیست.");
    }

    const filename = path.posix.basename(remotePath);

    res.setHeader(
      "Content-Disposition",
      `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`
    );

    res.setHeader(
      "Content-Type",
      "application/octet-stream"
    );

    await req.ftp.downloadTo(res, remotePath);

    if (!res.writableEnded) {
      res.end();
    }
  } catch (error) {
    if (!res.headersSent) {
      res.status(400).json({
        error: error.message || "دانلود فایل ناموفق بود."
      });
    } else {
      res.destroy(error);
    }
  }
});

// --------------------------------------------------
// Static files
// --------------------------------------------------

app.use(express.static(
  path.join(__dirname, "public"),
  {
    index: "index.html",
    dotfiles: "deny",
    etag: true,
    maxAge: IS_PRODUCTION ? "1h" : 0
  }
));

// --------------------------------------------------
// Not found
// --------------------------------------------------

app.use("/api", (req, res) => {
  res.status(404).json({
    error: "مسیر API پیدا نشد."
  });
});

// --------------------------------------------------
// Multer and general error handler
// --------------------------------------------------

app.use((error, req, res, next) => {
  if (res.headersSent) {
    return next(error);
  }

  if (error instanceof multer.MulterError) {
    const message = error.code === "LIMIT_FILE_SIZE"
      ? "حجم فایل از ۲۵ مگابایت بیشتر است."
      : "خطا در دریافت فایل.";

    return res.status(400).json({ error: message });
  }

  console.error("Server error:", error.message);

  res.status(500).json({
    error: "خطای داخلی سرور رخ داده است."
  });
});

// --------------------------------------------------
// Start server
// --------------------------------------------------

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log(`FTP Web Manager listening on port ${PORT}`);
});

// --------------------------------------------------
// Graceful shutdown
// --------------------------------------------------

async function shutdown() {
  console.log("Shutting down FTP Web Manager...");

  server.close(async () => {
    for (const sessionId of ftpConnections.keys()) {
      await closeConnection(sessionId);
    }

    process.exit(0);
  });

  setTimeout(() => process.exit(1), 10000).unref();
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

