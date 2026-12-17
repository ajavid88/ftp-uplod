"use strict";

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const ftp = require("basic-ftp");
const archiver = require("archiver");
const compressjs = require("compressjs");

const crypto = require("crypto");
const dns = require("dns").promises;
const net = require("net");
const path = require("path");
const os = require("os");
const fs = require("fs");
const fsp = fs.promises;
const { Readable, Writable } = require("stream");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PRODUCTION = (process.env.NODE_ENV || "development") === "production";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

const MAX_UPLOAD_SIZE = 25 * 1024 * 1024;
const MAX_TEXT_FILE_SIZE = 2 * 1024 * 1024;
const MAX_BULK_ITEMS = 100;
const MAX_ARCHIVE_ENTRIES = 300;
const MAX_ARCHIVE_INPUT_BYTES = 100 * 1024 * 1024;
const MAX_ARCHIVE_OUTPUT_BYTES = 120 * 1024 * 1024;
const MAX_COPY_FILE_BYTES = 512 * 1024 * 1024;
const MAX_RECURSION_DEPTH = 25;

if (!ADMIN_PASSWORD) throw new Error("ADMIN_PASSWORD environment variable is required.");
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must contain at least 32 characters.");
}

app.disable("x-powered-by");
app.set("trust proxy", process.env.TRUST_PROXY === "1" ? 1 : false);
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

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "تعداد تلاش‌های ورود بیش از حد مجاز است." }
});
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "تعداد درخواست‌ها بیش از حد مجاز است." }
});
app.use("/api", apiLimiter);

// A single live FTP connection is maintained for each authenticated session.
const ftpConnections = new Map();

function createCsrfToken() {
  return crypto.randomBytes(32).toString("hex");
}

function csrfProtection(req, res, next) {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") return next();
  const supplied = req.get("X-CSRF-Token") || "";
  const expected = req.session?.csrfToken || "";
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (!a.length || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: "توکن امنیتی نامعتبر است. صفحه را تازه‌سازی کنید." });
  }
  next();
}
app.use("/api", csrfProtection);

function getConnection(req) {
  const client = ftpConnections.get(req.sessionID);
  if (!client) throw new Error("اتصال FTP برقرار نیست.");
  return client;
}

async function closeConnection(sessionId) {
  const client = ftpConnections.get(sessionId);
  if (!client) return;
  ftpConnections.delete(sessionId);
  try { client.close(); } catch (_) { /* already closed */ }
}

function requireLogin(req, res, next) {
  if (!req.session.authenticated) return res.status(401).json({ error: "ابتدا وارد پنل شوید." });
  next();
}
function requireFTP(req, res, next) {
  try {
    req.ftp = getConnection(req);
    next();
  } catch (error) {
    res.status(409).json({ error: error.message });
  }
}

function isPrivateIPv4(address) {
  const p = address.split(".").map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 192 && b === 88);
}
function isPrivateIPv6(address) {
  const ip = address.toLowerCase();
  if (ip === "::" || ip === "::1" || ip.startsWith("fc") || ip.startsWith("fd") ||
      ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) return true;
  if (ip.startsWith("::ffff:")) {
    const mapped = ip.substring(7);
    if (net.isIPv4(mapped)) return isPrivateIPv4(mapped);
  }
  return false;
}
async function validateHost(host) {
  if (typeof host !== "string" || !host.trim() || host.length > 253) throw new Error("آدرس سرور معتبر نیست.");
  host = host.trim().replace(/\.$/, "");
  if (/[\s/\\@?#\r\n\0]/.test(host) || host.toLowerCase() === "localhost") throw new Error("نام میزبان معتبر نیست.");
  const ipVersion = net.isIP(host);
  if (ipVersion === 4 && isPrivateIPv4(host)) throw new Error("اتصال به IP خصوصی یا محلی مجاز نیست.");
  if (ipVersion === 6 && isPrivateIPv6(host)) throw new Error("اتصال به IP خصوصی یا محلی مجاز نیست.");
  if (ipVersion) return host;
  if (!/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$/.test(host)) {
    throw new Error("نام دامنه معتبر نیست.");
  }
  let addresses;
  try { addresses = await dns.lookup(host, { all: true, verbatim: true }); }
  catch (_) { throw new Error("امکان شناسایی آدرس سرور وجود ندارد."); }
  if (!addresses.length) throw new Error("دامنه به IP معتبری اشاره نمی‌کند.");
  for (const entry of addresses) {
    if ((entry.family === 4 && isPrivateIPv4(entry.address)) || (entry.family === 6 && isPrivateIPv6(entry.address))) {
      throw new Error("دامنه به IP خصوصی یا محلی اشاره می‌کند.");
    }
  }
  return host;
}

function safePath(value) {
  if (typeof value !== "string" || value.length > 2048 || /[\0\r\n\\]/.test(value)) {
    throw new Error("مسیر فایل نامعتبر است.");
  }
  if (value.split("/").some(part => part === "..")) throw new Error("استفاده از مسیر والد مجاز نیست.");
  return path.posix.normalize(value.startsWith("/") ? value : `/${value}`);
}
function safeName(value) {
  if (typeof value !== "string" || !value.trim() || value === "." || value === ".." ||
      value.length > 255 || /[\/\\\0\r\n]/.test(value)) {
    throw new Error("نام فایل یا پوشه معتبر نیست.");
  }
  return value.trim();
}
function isDirectory(item) {
  return item.type === 2 || item.isDirectory === true;
}
function getPermissions(item) {
  return typeof item.permissions === "string" ? item.permissions : "";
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
function assertNotRoot(remotePath) {
  if (remotePath === "/") throw new Error("انجام این عملیات روی مسیر اصلی مجاز نیست.");
}
function isSameOrChild(parent, candidate) {
  return candidate === parent || candidate.startsWith(parent === "/" ? "/" : `${parent}/`);
}
async function getRemoteItem(client, remotePath) {
  const p = safePath(remotePath);
  assertNotRoot(p);
  const parent = path.posix.dirname(p);
  const name = path.posix.basename(p);
  const listing = await client.list(parent);
  const item = listing.find(entry => entry.name === name && entry.name !== "." && entry.name !== "..");
  if (!item) throw new Error(`فایل یا پوشه پیدا نشد: ${p}`);
  return item;
}
async function ensureRemoteDirectory(client, remotePath) {
  await client.ensureDir(safePath(remotePath));
  await client.cd("/");
}
async function assertRemoteDirectory(client, remotePath) {
  const p = safePath(remotePath);
  if (p === "/") return;
  const item = await getRemoteItem(client, p);
  if (!isDirectory(item)) throw new Error("مسیر مقصد یک پوشه نیست.");
}
async function assertDestinationFree(client, remotePath) {
  const p = safePath(remotePath);
  const parent = path.posix.dirname(p);
  const name = path.posix.basename(p);
  const list = await client.list(parent);
  if (list.some(entry => entry.name === name)) throw new Error(`موردی با نام «${name}» از قبل در مقصد وجود دارد.`);
}

async function downloadRemoteBuffer(client, remotePath, limitBytes) {
  const chunks = [];
  let total = 0;
  const sink = new Writable({
    write(chunk, encoding, callback) {
      total += chunk.length;
      if (total > limitBytes) return callback(new Error("حجم فایل از محدودیت عملیات بیشتر است."));
      chunks.push(Buffer.from(chunk));
      callback();
    }
  });
  await client.downloadTo(sink, remotePath);
  return Buffer.concat(chunks);
}

async function copyRemoteItem(client, sourcePath, destinationPath, tempDir, depth = 0, counter = { entries: 0 }) {
  if (depth > MAX_RECURSION_DEPTH) throw new Error("عمق پوشه‌ها بیش از حد مجاز است.");
  const source = safePath(sourcePath);
  const destination = safePath(destinationPath);
  assertNotRoot(source);
  assertNotRoot(destination);
  if (isSameOrChild(source, destination)) throw new Error("کپی یک پوشه درون خودش مجاز نیست.");

  const item = await getRemoteItem(client, source);
  counter.entries += 1;
  if (counter.entries > 2000) throw new Error("تعداد فایل‌ها و پوشه‌ها برای کپی بیش از حد مجاز است.");

  await assertDestinationFree(client, destination);
  if (isDirectory(item)) {
    await ensureRemoteDirectory(client, destination);
    const children = (await client.list(source)).filter(entry => entry.name !== "." && entry.name !== "..");
    for (const child of children) {
      const childSource = path.posix.join(source, child.name);
      const childDestination = path.posix.join(destination, child.name);
      await copyRemoteItem(client, childSource, childDestination, tempDir, depth + 1, counter);
    }
    return;
  }

  const size = Number(item.size) || 0;
  if (size > MAX_COPY_FILE_BYTES) throw new Error(`فایل ${item.name} از سقف اندازه کپی بیشتر است.`);
  const localPath = path.join(tempDir, crypto.randomBytes(12).toString("hex"));
  try {
    await client.downloadTo(fs.createWriteStream(localPath), source);
    await client.uploadFrom(fs.createReadStream(localPath), destination);
  } finally {
    await fsp.rm(localPath, { force: true }).catch(() => {});
  }
}

async function collectArchiveEntries(client, remotePath, archiveName, entries, stats, depth = 0) {
  if (depth > MAX_RECURSION_DEPTH) throw new Error("عمق پوشه‌ها بیش از حد مجاز است.");
  const source = safePath(remotePath);
  const item = await getRemoteItem(client, source);
  stats.count += 1;
  if (stats.count > MAX_ARCHIVE_ENTRIES) throw new Error("تعداد فایل‌ها و پوشه‌ها برای آرشیو بیش از حد مجاز است.");

  if (isDirectory(item)) {
    entries.push({ name: `${archiveName.replace(/\/$/, "")}/`, type: "directory", buffer: Buffer.alloc(0) });
    const children = (await client.list(source)).filter(entry => entry.name !== "." && entry.name !== "..");
    for (const child of children) {
      await collectArchiveEntries(
        client,
        path.posix.join(source, child.name),
        path.posix.join(archiveName, child.name),
        entries,
        stats,
        depth + 1
      );
    }
    return;
  }

  const size = Number(item.size) || 0;
  stats.bytes += size;
  if (stats.bytes > MAX_ARCHIVE_INPUT_BYTES) throw new Error("حجم مجموع فایل‌ها از سقف ساخت آرشیو بیشتر است.");
  const buffer = await downloadRemoteBuffer(client, source, MAX_ARCHIVE_INPUT_BYTES - (stats.bytes - size));
  entries.push({ name: archiveName, type: "file", buffer });
}

function buildArchiveBuffer(format, entries) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const output = new Writable({
      write(chunk, encoding, callback) {
        total += chunk.length;
        if (total > MAX_ARCHIVE_OUTPUT_BYTES) return callback(new Error("حجم آرشیو خروجی از سقف مجاز بیشتر است."));
        chunks.push(Buffer.from(chunk));
        callback();
      }
    });
    const archive = archiver(format, format === "zip" ? { zlib: { level: 6 } } : {});
    const fail = error => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    archive.on("warning", error => {
      if (error.code !== "ENOENT") fail(error);
    });
    archive.on("error", fail);
    output.on("error", fail);
    output.on("finish", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    archive.pipe(output);
    for (const entry of entries) {
      if (entry.type === "directory") {
        archive.append(null, { name: entry.name, mode: 0o40755 });
      } else {
        archive.append(entry.buffer, { name: entry.name });
      }
    }
    Promise.resolve(archive.finalize()).catch(fail);
  });
}

app.get("/health", (req, res) => res.json({ status: "ok", service: "ftp-web-manager" }));

app.get("/api/session", (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = createCsrfToken();
  res.json({
    authenticated: Boolean(req.session.authenticated),
    connected: ftpConnections.has(req.sessionID),
    csrfToken: req.session.csrfToken
  });
});

app.post("/api/login", loginLimiter, (req, res, next) => {
  const password = req.body?.password;
  if (typeof password !== "string") return res.status(400).json({ error: "رمز عبور وارد نشده است." });
  const supplied = Buffer.from(password);
  const expected = Buffer.from(ADMIN_PASSWORD);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return res.status(401).json({ error: "رمز عبور اشتباه است." });
  }
  req.session.regenerate(error => {
    if (error) return next(error);
    req.session.authenticated = true;
    req.session.csrfToken = createCsrfToken();
    req.session.save(saveError => {
      if (saveError) return next(saveError);
      res.json({ success: true, csrfToken: req.session.csrfToken });
    });
  });
});

app.post("/api/logout", requireLogin, async (req, res, next) => {
  const sessionId = req.sessionID;
  await closeConnection(sessionId);
  req.session.destroy(error => {
    if (error) return next(error);
    res.clearCookie("ftp_manager_session", { httpOnly: true, secure: IS_PRODUCTION, sameSite: "lax" });
    res.json({ success: true });
  });
});

app.post("/api/connect", requireLogin, async (req, res) => {
  let client;
  try {
    const { host, username, password, port, secure } = req.body || {};
    if (typeof username !== "string" || !username.trim() || typeof password !== "string" || !password ||
        !Number.isInteger(Number(port)) || Number(port) < 1 || Number(port) > 65535 || typeof secure !== "boolean") {
      return res.status(400).json({ error: "اطلاعات اتصال FTP معتبر نیست." });
    }
    const validatedHost = await validateHost(host);
    await closeConnection(req.sessionID);
    client = new ftp.Client(20000);
    client.ftp.verbose = false;
    await client.access({
      host: validatedHost,
      user: username.trim(),
      password,
      port: Number(port),
      secure,
      secureOptions: { rejectUnauthorized: true }
    });
    ftpConnections.set(req.sessionID, client);
    res.json({ success: true, message: "اتصال برقرار شد." });
  } catch (error) {
    if (client) { try { client.close(); } catch (_) {} }
    res.status(400).json({ error: error.message || "اتصال FTP برقرار نشد." });
  }
});

app.post("/api/disconnect", requireLogin, async (req, res) => {
  await closeConnection(req.sessionID);
  res.json({ success: true });
});

app.get("/api/list", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.query.path || "/");
    const items = await req.ftp.list(remotePath);
    res.json({
      path: remotePath,
      entries: items.filter(item => item.name !== "." && item.name !== "..").map(publicFileInfo)
    });
  } catch (error) {
    res.status(400).json({ error: error.message || "دریافت فهرست فایل‌ها ناموفق بود." });
  }
});

app.post("/api/mkdir", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    assertNotRoot(remotePath);
    await req.ftp.ensureDir(remotePath);
    await req.ftp.cd("/");
    res.json({ success: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "ساخت پوشه ناموفق بود." });
  }
});

app.post("/api/create-file", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    assertNotRoot(remotePath);
    await req.ftp.uploadFrom(Readable.from([Buffer.alloc(0)]), remotePath);
    res.json({ success: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "ساخت فایل ناموفق بود." });
  }
});

app.post("/api/rename", requireLogin, requireFTP, async (req, res) => {
  try {
    const oldPath = safePath(req.body.oldPath);
    const newPath = safePath(req.body.newPath);
    assertNotRoot(oldPath);
    assertNotRoot(newPath);
    if (oldPath === newPath) throw new Error("نام جدید با نام قبلی یکسان است.");
    await req.ftp.rename(oldPath, newPath);
    res.json({ success: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "تغییر نام ناموفق بود." });
  }
});

app.post("/api/delete", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    assertNotRoot(remotePath);
    const item = await getRemoteItem(req.ftp, remotePath);
    if (isDirectory(item)) {
      const children = (await req.ftp.list(remotePath)).filter(entry => entry.name !== "." && entry.name !== "..");
      if (children.length) throw new Error("پوشه خالی نیست. ابتدا محتویات آن را حذف کنید.");
      await req.ftp.removeDir(remotePath);
    } else {
      await req.ftp.remove(remotePath);
    }
    res.json({ success: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "حذف ناموفق بود." });
  }
});

app.post("/api/chmod", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    const mode = String(req.body.mode || "");
    assertNotRoot(remotePath);
    if (!/^[0-7]{3,4}$/.test(mode)) throw new Error("Permission باید عدد اکتال معتبر باشد.");
    if (/[\r\n]/.test(remotePath)) throw new Error("مسیر نامعتبر است.");
    await req.ftp.send(`SITE CHMOD ${mode} ${remotePath}`);
    res.json({ success: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "تغییر Permission ناموفق بود." });
  }
});

app.get("/api/read", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.query.path);
    assertNotRoot(remotePath);
    const buffer = await downloadRemoteBuffer(req.ftp, remotePath, MAX_TEXT_FILE_SIZE);
    res.json({ path: remotePath, content: buffer.toString("utf8") });
  } catch (error) {
    res.status(400).json({ error: error.message || "خواندن فایل ناموفق بود." });
  }
});

app.post("/api/save", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.body.path);
    const content = req.body.content;
    assertNotRoot(remotePath);
    if (typeof content !== "string") throw new Error("محتوای فایل معتبر نیست.");
    const buffer = Buffer.from(content, "utf8");
    if (buffer.length > MAX_TEXT_FILE_SIZE) throw new Error("حجم فایل بیش از حد مجاز است.");
    await req.ftp.uploadFrom(Readable.from([buffer]), remotePath);
    res.json({ success: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "ذخیره فایل ناموفق بود." });
  }
});

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_UPLOAD_SIZE, files: 1 } });
app.post("/api/upload", requireLogin, requireFTP, upload.single("file"), async (req, res) => {
  try {
    if (!req.file) throw new Error("فایلی برای آپلود انتخاب نشده است.");
    const directory = safePath(req.body.path || "/");
    const filename = safeName(req.file.originalname);
    const remotePath = safePath(path.posix.join(directory, filename));
    await req.ftp.uploadFrom(Readable.from([req.file.buffer]), remotePath);
    res.json({ success: true, filename });
  } catch (error) {
    res.status(400).json({ error: error.message || "آپلود فایل ناموفق بود." });
  }
});

app.get("/api/download", requireLogin, requireFTP, async (req, res) => {
  try {
    const remotePath = safePath(req.query.path);
    assertNotRoot(remotePath);
    const filename = path.posix.basename(remotePath);
    res.setHeader("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
    res.setHeader("Content-Type", "application/octet-stream");
    await req.ftp.downloadTo(res, remotePath);
    if (!res.writableEnded) res.end();
  } catch (error) {
    if (!res.headersSent) res.status(400).json({ error: error.message || "دانلود فایل ناموفق بود." });
    else res.destroy(error);
  }
});

// Copy selected files/directories recursively to another directory on this FTP server.
app.post("/api/files/copy", requireLogin, requireFTP, async (req, res) => {
  let tempDir;
  try {
    const rawPaths = req.body.paths;
    const destination = safePath(req.body.destination);
    if (!Array.isArray(rawPaths) || rawPaths.length < 1 || rawPaths.length > MAX_BULK_ITEMS) {
      throw new Error(`تعداد موارد انتخاب‌شده باید بین ۱ تا ${MAX_BULK_ITEMS} باشد.`);
    }
    await assertRemoteDirectory(req.ftp, destination);
    const paths = [...new Set(rawPaths.map(safePath))];
    if (paths.some(p => p === "/")) throw new Error("کپی مسیر اصلی مجاز نیست.");
    tempDir = await fsp.mkdtemp(path.join(os.tmpdir(), "ftpwm-copy-"));
    const counter = { entries: 0 };
    for (const source of paths) {
      const destinationPath = path.posix.join(destination, path.posix.basename(source));
      await copyRemoteItem(req.ftp, source, destinationPath, tempDir, 0, counter);
    }
    res.json({ success: true, copied: paths.length, processedEntries: counter.entries });
  } catch (error) {
    res.status(400).json({ error: error.message || "کپی فایل‌ها ناموفق بود." });
  } finally {
    if (tempDir) await fsp.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
});

// Move uses FTP RNFR/RNTO (rename), so source and destination remain on the same FTP server.
app.post("/api/files/move", requireLogin, requireFTP, async (req, res) => {
  try {
    const rawPaths = req.body.paths;
    const destination = safePath(req.body.destination);
    if (!Array.isArray(rawPaths) || rawPaths.length < 1 || rawPaths.length > MAX_BULK_ITEMS) {
      throw new Error(`تعداد موارد انتخاب‌شده باید بین ۱ تا ${MAX_BULK_ITEMS} باشد.`);
    }
    await assertRemoteDirectory(req.ftp, destination);
    const paths = [...new Set(rawPaths.map(safePath))];
    for (const source of paths) {
      assertNotRoot(source);
      if (isSameOrChild(source, destination)) throw new Error("انتقال یک پوشه به داخل خودش مجاز نیست.");
      const target = path.posix.join(destination, path.posix.basename(source));
      if (source === target) throw new Error("مورد انتخاب‌شده از قبل در همین پوشه است.");
      await assertDestinationFree(req.ftp, target);
      await req.ftp.rename(source, target);
    }
    res.json({ success: true, moved: paths.length });
  } catch (error) {
    res.status(400).json({ error: error.message || "انتقال فایل‌ها ناموفق بود." });
  }
});

async function removeRemoteItem(client, remotePath, depth = 0, counter = { entries: 0 }) {
  if (depth > MAX_RECURSION_DEPTH) throw new Error("عمق پوشه‌ها بیش از حد مجاز است.");
  counter.entries += 1;
  if (counter.entries > 2000) throw new Error("تعداد موارد برای حذف بیش از حد مجاز است.");
  const item = await getRemoteItem(client, remotePath);
  if (isDirectory(item)) {
    const children = (await client.list(remotePath)).filter(entry => entry.name !== "." && entry.name !== "..");
    for (const child of children) {
      await removeRemoteItem(client, path.posix.join(remotePath, child.name), depth + 1, counter);
    }
    await client.removeDir(remotePath);
  } else {
    await client.remove(remotePath);
  }
}

app.post("/api/files/delete", requireLogin, requireFTP, async (req, res) => {
  try {
    const rawPaths = req.body.paths;
    if (!Array.isArray(rawPaths) || rawPaths.length < 1 || rawPaths.length > MAX_BULK_ITEMS) {
      throw new Error(`تعداد موارد انتخاب‌شده باید بین ۱ تا ${MAX_BULK_ITEMS} باشد.`);
    }
    const paths = [...new Set(rawPaths.map(safePath))];
    if (paths.includes("/")) throw new Error("حذف مسیر اصلی مجاز نیست.");
    const counter = { entries: 0 };
    for (const remotePath of paths) await removeRemoteItem(req.ftp, remotePath, 0, counter);
    res.json({ success: true, deleted: paths.length });
  } catch (error) {
    res.status(400).json({ error: error.message || "حذف گروهی ناموفق بود." });
  }
});

// Build ZIP, TAR, or TAR.BZ2 from selected remote files/folders and save it to FTP.
app.post("/api/archive", requireLogin, requireFTP, async (req, res) => {
  try {
    const rawPaths = req.body.paths;
    const destination = safePath(req.body.destination || "/");
    const format = String(req.body.format || "zip").toLowerCase();
    let filename = safeName(req.body.filename || "archive");
    if (!Array.isArray(rawPaths) || rawPaths.length < 1 || rawPaths.length > MAX_BULK_ITEMS) {
      throw new Error(`تعداد موارد انتخاب‌شده باید بین ۱ تا ${MAX_BULK_ITEMS} باشد.`);
    }
    if (!["zip", "tar", "tar.bz2"].includes(format)) throw new Error("قالب آرشیو پشتیبانی نمی‌شود.");
    const extension = format === "tar.bz2" ? ".tar.bz2" : `.${format}`;
    if (!filename.toLowerCase().endsWith(extension)) filename += extension;
    const target = safePath(path.posix.join(destination, filename));
    await assertDestinationFree(req.ftp, target);

    await assertRemoteDirectory(req.ftp, destination);
    const paths = [...new Set(rawPaths.map(safePath))];
    const entries = [];
    const stats = { count: 0, bytes: 0 };
    for (const source of paths) {
      assertNotRoot(source);
      const name = path.posix.basename(source);
      await collectArchiveEntries(req.ftp, source, name, entries, stats);
    }
    const baseFormat = format === "zip" ? "zip" : "tar";
    let buffer = await buildArchiveBuffer(baseFormat, entries);
    if (format === "tar.bz2") {
      const compressed = compressjs.Bzip2.compressFile(buffer, undefined, 6);
      buffer = Buffer.from(compressed);
    }
    if (buffer.length > MAX_ARCHIVE_OUTPUT_BYTES) throw new Error("حجم آرشیو خروجی از سقف مجاز بیشتر است.");
    await req.ftp.uploadFrom(Readable.from([buffer]), target);
    res.json({ success: true, filename, path: target, size: buffer.length, entries: stats.count });
  } catch (error) {
    res.status(400).json({ error: error.message || "ساخت آرشیو ناموفق بود." });
  }
});

app.use(express.static(path.join(__dirname, "public"), {
  index: "index.html",
  dotfiles: "deny",
  etag: true,
  maxAge: IS_PRODUCTION ? "1h" : 0
}));
app.use("/api", (req, res) => res.status(404).json({ error: "مسیر API پیدا نشد." }));
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  const status = error instanceof multer.MulterError ? 400 : 500;
  res.status(status).json({ error: status === 400 ? error.message : "خطای داخلی سرور رخ داد." });
});

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log(`FTP Web Manager listening on ${PORT}`);
});

async function shutdown() {
  server.close(async () => {
    for (const sessionId of ftpConnections.keys()) await closeConnection(sessionId);
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
