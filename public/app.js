"use strict";

const $ = (id) => document.getElementById(id);

const state = {
  csrfToken: "",
  currentPath: "/",
  entries: [],
  editingFile: null,
  dialogAction: null,
  selectedPaths: new Set()
};

const elements = {
  loginView: $("loginView"),
  loginForm: $("loginForm"),
  adminPassword: $("adminPassword"),
  logoutButton: $("logoutButton"),
  ftpView: $("ftpView"),
  connectForm: $("connectForm"),
  ftpHost: $("ftpHost"),
  ftpUsername: $("ftpUsername"),
  ftpPassword: $("ftpPassword"),
  ftpPort: $("ftpPort"),
  ftpProtocol: $("ftpProtocol"),
  connectButton: $("connectButton"),
  managerView: $("managerView"),
  connectionStatus: $("connectionStatus"),
  disconnectButton: $("disconnectButton"),
  currentPath: $("currentPath"),
  goPathButton: $("goPathButton"),
  refreshButton: $("refreshButton"),
  newFolderButton: $("newFolderButton"),
  newFileButton: $("newFileButton"),
  uploadInput: $("uploadInput"),
  fileList: $("fileList"),
  fileCount: $("fileCount"),
  selectAllFilesCheckbox: $("selectAllFilesCheckbox"),
  selectedCount: $("selectedCount"),
  copySelectedButton: $("copySelectedButton"),
  moveSelectedButton: $("moveSelectedButton"),
  archiveSelectedButton: $("archiveSelectedButton"),
  deleteSelectedButton: $("deleteSelectedButton"),
  clearSelectionButton: $("clearSelectionButton"),
  themeToggle: $("themeToggle"),
  editorModal: $("editorModal"),
  editorFileName: $("editorFileName"),
  editorContent: $("editorContent"),
  saveFileButton: $("saveFileButton"),
  dialogModal: $("dialogModal"),
  dialogTitle: $("dialogTitle"),
  dialogBody: $("dialogBody"),
  dialogConfirmButton: $("dialogConfirmButton"),
  notification: $("notification")
};

let notificationTimer;

/* ----------------------------- API ----------------------------- */

async function api(url, options = {}) {
  const headers = new Headers(options.headers || {});
  const method = (options.method || "GET").toUpperCase();

  if (options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    headers.set("X-CSRF-Token", state.csrfToken);
  }

  const response = await fetch(url, {
    credentials: "same-origin",
    ...options,
    method,
    headers
  });

  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : null;

  if (!response.ok) {
    if (response.status === 401) showLogin();
    throw new Error(data?.error || `خطای سرور (${response.status})`);
  }
  return data;
}

/* -------------------------- Notifications -------------------------- */

function notify(message, type = "info") {
  elements.notification.textContent = message;
  elements.notification.className = `notification show ${type}`;
  clearTimeout(notificationTimer);
  notificationTimer = setTimeout(() => {
    elements.notification.className = "notification";
  }, 4000);
}

function setLoading(button, loading, text) {
  if (!button) return;
  if (loading) {
    button.dataset.originalText = button.textContent;
    button.disabled = true;
    button.textContent = text || "لطفاً صبر کنید...";
  } else {
    button.disabled = false;
    if (button.dataset.originalText !== undefined) {
      button.textContent = button.dataset.originalText;
      delete button.dataset.originalText;
    }
  }
}

/* ----------------------------- Views ----------------------------- */

// توکن CSRF را هنگام نمایش فرم ورود پاک نکن؛ درخواست ورود به همین توکن نیاز دارد.
function showLogin() {
  elements.loginView.classList.remove("hidden");
  elements.ftpView.classList.add("hidden");
  elements.managerView.classList.add("hidden");
  elements.logoutButton.classList.add("hidden");
}

function showFtpForm() {
  elements.loginView.classList.add("hidden");
  elements.ftpView.classList.remove("hidden");
  elements.managerView.classList.add("hidden");
  elements.logoutButton.classList.remove("hidden");
}

function showManager() {
  elements.loginView.classList.add("hidden");
  elements.ftpView.classList.add("hidden");
  elements.managerView.classList.remove("hidden");
  elements.logoutButton.classList.remove("hidden");
  setConnectionStatus(true);
}

function setConnectionStatus(connected) {
  elements.connectionStatus.textContent = connected ? "متصل به FTP" : "قطع اتصال";
  elements.connectionStatus.classList.toggle("connected", connected);
  elements.connectionStatus.classList.toggle("disconnected", !connected);
}

/* ----------------------------- Helpers ----------------------------- */

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  })[char]);
}

function formatSize(bytes) {
  const size = Number(bytes) || 0;
  if (size < 1024) return `${size} بایت`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  if (size < 1024 * 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  return `${(size / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString("fa-IR");
}

function normalizePath(value) {
  if (!value) return "/";
  const parts = [];
  for (const part of String(value).split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") { parts.pop(); continue; }
    parts.push(part);
  }
  return "/" + parts.join("/");
}

function parentPath(value) {
  const normalized = normalizePath(value);
  if (normalized === "/") return "/";
  const parts = normalized.split("/").filter(Boolean);
  parts.pop();
  return "/" + parts.join("/");
}

function joinPath(base, name) {
  return normalizePath(`${base}/${name}`);
}

function clearSelection() {
  state.selectedPaths.clear();
  updateSelectionUI();
}

function updateSelectionUI() {
  const count = state.selectedPaths.size;
  elements.selectedCount.textContent = new Intl.NumberFormat("fa-IR").format(count);
  const disabled = count === 0;
  for (const button of [
    elements.copySelectedButton,
    elements.moveSelectedButton,
    elements.archiveSelectedButton,
    elements.deleteSelectedButton,
    elements.clearSelectionButton
  ]) button.disabled = disabled;

  const boxes = [...elements.fileList.querySelectorAll(".file-check")];
  const checked = boxes.filter(box => box.checked).length;
  elements.selectAllFilesCheckbox.checked = boxes.length > 0 && checked === boxes.length;
  elements.selectAllFilesCheckbox.indeterminate = checked > 0 && checked < boxes.length;
}

/* ----------------------------- Theme ----------------------------- */

function applyTheme(theme) {
  const safeTheme = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = safeTheme;
  elements.themeToggle.textContent = safeTheme === "dark" ? "☀️ حالت روشن" : "🌙 حالت تاریک";
  elements.themeToggle.setAttribute("aria-label", safeTheme === "dark" ? "فعال‌کردن پوسته روشن" : "فعال‌کردن پوسته تاریک");
  try { localStorage.setItem("ftpwm-theme", safeTheme); } catch (_) { /* storage unavailable */ }
}

elements.themeToggle.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(next);
});

try {
  applyTheme(localStorage.getItem("ftpwm-theme") || "dark");
} catch (_) {
  applyTheme("dark");
}

/* ------------------------- Initialization ------------------------- */

async function initialize() {
  try {
    const session = await api("/api/session");
    state.csrfToken = session.csrfToken || "";
    if (!session.authenticated) {
      showLogin();
      return;
    }
    if (session.connected) {
      showManager();
      await loadDirectory("/");
    } else {
      showFtpForm();
    }
  } catch (error) {
    showLogin();
    notify(error.message, "error");
  }
}

/* ------------------------------- Login ------------------------------- */

elements.loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = elements.adminPassword.value;
  if (!password) return notify("رمز عبور پنل را وارد کنید.", "error");

  const button = elements.loginForm.querySelector('button[type="submit"]');
  setLoading(button, true, "در حال ورود...");
  try {
    const result = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ password })
    });
    state.csrfToken = result.csrfToken || "";
    elements.adminPassword.value = "";
    showFtpForm();
    notify("ورود موفقیت‌آمیز بود.", "success");
  } catch (error) {
    notify(error.message, "error");
  } finally {
    setLoading(button, false);
  }
});

/* ------------------------------- Logout ------------------------------- */

elements.logoutButton.addEventListener("click", async () => {
  try {
    await api("/api/logout", { method: "POST" });
    state.selectedPaths.clear();
    state.entries = [];
    state.currentPath = "/";
    state.csrfToken = "";
    showLogin();
    const freshSession = await api("/api/session");
    state.csrfToken = freshSession.csrfToken || "";
    notify("از پنل خارج شدید.", "success");
  } catch (error) {
    notify(error.message, "error");
  }
});

/* ---------------------------- FTP Connection ---------------------------- */

elements.connectForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const host = elements.ftpHost.value.trim();
  const username = elements.ftpUsername.value.trim();
  const password = elements.ftpPassword.value;
  const port = Number(elements.ftpPort.value);
  const secure = elements.ftpProtocol.value === "ftps";
  if (!host || !username || !password || !port) return notify("تمام اطلاعات اتصال را وارد کنید.", "error");

  setLoading(elements.connectButton, true, "در حال اتصال...");
  try {
    await api("/api/connect", {
      method: "POST",
      body: JSON.stringify({ host, username, password, port, secure })
    });
    elements.ftpPassword.value = "";
    state.currentPath = "/";
    showManager();
    await loadDirectory("/");
    notify("اتصال FTP برقرار شد.", "success");
  } catch (error) {
    notify(error.message, "error");
  } finally {
    setLoading(elements.connectButton, false);
  }
});

elements.disconnectButton.addEventListener("click", async () => {
  try {
    await api("/api/disconnect", { method: "POST" });
    state.entries = [];
    clearSelection();
    state.currentPath = "/";
    showFtpForm();
    setConnectionStatus(false);
    notify("اتصال FTP قطع شد.", "success");
  } catch (error) {
    notify(error.message, "error");
  }
});

/* -------------------------- Directory Listing -------------------------- */

async function loadDirectory(value = state.currentPath) {
  const target = normalizePath(value);
  elements.fileList.innerHTML = '<tr><td colspan="6" class="empty-message">در حال دریافت فهرست فایل‌ها...</td></tr>';
  try {
    const result = await api(`/api/list?path=${encodeURIComponent(target)}`);
    state.currentPath = result.path || target;
    state.entries = Array.isArray(result.entries) ? result.entries : [];
    elements.currentPath.value = state.currentPath;
    clearSelection();
    renderDirectory();
  } catch (error) {
    elements.fileList.innerHTML = `<tr><td colspan="6" class="empty-message">${escapeHtml(error.message)}</td></tr>`;
    notify(error.message, "error");
  }
}

function renderDirectory() {
  const directories = state.entries.filter(item => item.isDirectory);
  const files = state.entries.filter(item => !item.isDirectory);
  const entries = [...directories, ...files];
  elements.fileCount.textContent = `${new Intl.NumberFormat("fa-IR").format(entries.length)} مورد`;

  if (!entries.length) {
    elements.fileList.innerHTML = '<tr><td colspan="6" class="empty-message">این پوشه خالی است.</td></tr>';
    updateSelectionUI();
    return;
  }

  const parentRow = state.currentPath !== "/" ? `
    <tr class="parent-row">
      <td class="checkbox-column">—</td>
      <td><span class="file-name directory" data-action="parent">📁 ..</span></td>
      <td>پوشه والد</td><td>—</td><td>—</td><td>—</td>
    </tr>` : "";

  const rows = entries.map(item => {
    const name = String(item.name || "");
    const fullPath = joinPath(state.currentPath, name);
    const isDir = Boolean(item.isDirectory);
    const icon = isDir ? "📁" : "📄";
    return `
      <tr data-path="${escapeHtml(fullPath)}">
        <td class="checkbox-column">
          <input class="file-check" type="checkbox" data-select-path="${escapeHtml(fullPath)}" aria-label="انتخاب ${escapeHtml(name)}">
        </td>
        <td>
          <span class="file-name ${isDir ? "directory" : "file"}" data-action="${isDir ? "open" : "none"}">${icon} ${escapeHtml(name)}</span>
        </td>
        <td>${isDir ? "پوشه" : "فایل"}</td>
        <td>${isDir ? "—" : formatSize(item.size)}</td>
        <td>${formatDate(item.modifiedAt)}</td>
        <td>
          <div class="file-actions">
            ${isDir ? "" : `
              <button class="button button-secondary" data-action="download" type="button">دانلود</button>
              <button class="button button-secondary" data-action="edit" type="button">ویرایش</button>
            `}
            <button class="button button-secondary" data-action="rename" type="button">تغییر نام</button>
            <button class="button button-secondary" data-action="chmod" type="button">دسترسی</button>
            <button class="button button-danger" data-action="delete" type="button">حذف</button>
          </div>
        </td>
      </tr>`;
  }).join("");

  elements.fileList.innerHTML = parentRow + rows;
  updateSelectionUI();
}

/* ---------------------------- Selection ---------------------------- */

elements.fileList.addEventListener("change", (event) => {
  const checkbox = event.target.closest(".file-check");
  if (!checkbox) return;
  const path = checkbox.dataset.selectPath;
  if (checkbox.checked) state.selectedPaths.add(path);
  else state.selectedPaths.delete(path);
  updateSelectionUI();
});

elements.selectAllFilesCheckbox.addEventListener("change", () => {
  const boxes = elements.fileList.querySelectorAll(".file-check");
  for (const box of boxes) {
    box.checked = elements.selectAllFilesCheckbox.checked;
    const path = box.dataset.selectPath;
    if (box.checked) state.selectedPaths.add(path);
    else state.selectedPaths.delete(path);
  }
  updateSelectionUI();
});

elements.clearSelectionButton.addEventListener("click", () => {
  clearSelection();
  for (const box of elements.fileList.querySelectorAll(".file-check")) box.checked = false;
});

/* ---------------------------- File Actions ---------------------------- */

elements.fileList.addEventListener("click", async (event) => {
  if (event.target.closest(".file-check")) return;
  const target = event.target.closest("[data-action]");
  if (!target) return;
  const action = target.dataset.action;
  if (action === "parent") {
    await loadDirectory(parentPath(state.currentPath));
    return;
  }
  const row = target.closest("tr[data-path]");
  if (!row) return;
  const remotePath = row.dataset.path;
  const item = state.entries.find(entry => joinPath(state.currentPath, entry.name) === remotePath);
  if (!item) return;

  switch (action) {
    case "open": await loadDirectory(remotePath); break;
    case "download": downloadFile(remotePath); break;
    case "edit": await openEditor(remotePath); break;
    case "rename": openRenameDialog(remotePath, item.name); break;
    case "delete": openDeleteDialog(remotePath, item.name, item.isDirectory); break;
    case "chmod": openChmodDialog(remotePath, item.name, item.permissions); break;
  }
});

/* ------------------------------ Navigation ------------------------------ */

elements.goPathButton.addEventListener("click", () => loadDirectory(elements.currentPath.value));
elements.currentPath.addEventListener("keydown", event => {
  if (event.key === "Enter") loadDirectory(elements.currentPath.value);
});
elements.refreshButton.addEventListener("click", () => loadDirectory(state.currentPath));

/* -------------------------- Dialog infrastructure -------------------------- */

function openModal(modal) { modal.classList.remove("hidden"); }
function closeModal(modal) { modal.classList.add("hidden"); }

document.querySelectorAll("[data-close]").forEach(button => {
  button.addEventListener("click", () => {
    const modal = button.closest(".modal");
    if (modal) closeModal(modal);
  });
});

document.querySelectorAll(".modal").forEach(modal => {
  modal.addEventListener("click", event => {
    if (event.target === modal) closeModal(modal);
  });
});

function showDialog(title, bodyHtml, action, confirmText = "تأیید") {
  elements.dialogTitle.textContent = title;
  elements.dialogBody.innerHTML = bodyHtml;
  state.dialogAction = action;
  elements.dialogConfirmButton.textContent = confirmText;
  openModal(elements.dialogModal);
}

function openInputDialog(title, description, callback, initialValue = "") {
  showDialog(title, `
    <p>${escapeHtml(description)}</p>
    <input id="dialogInput" type="text" value="${escapeHtml(initialValue)}" autocomplete="off">
  `, async () => {
    const value = $("dialogInput").value.trim();
    if (!value) { notify("مقدار را وارد کنید.", "error"); return false; }
    await callback(value);
    return true;
  });
  $("dialogInput").focus();
}

elements.dialogConfirmButton.addEventListener("click", async () => {
  if (!state.dialogAction) return;
  setLoading(elements.dialogConfirmButton, true, "در حال اجرا...");
  try {
    const completed = await state.dialogAction();
    if (completed !== false) {
      closeModal(elements.dialogModal);
      state.dialogAction = null;
    }
  } catch (error) {
    notify(error.message, "error");
  } finally {
    setLoading(elements.dialogConfirmButton, false);
  }
});

/* --------------------------- Create New Items --------------------------- */

elements.newFolderButton.addEventListener("click", () => {
  openInputDialog("ساخت پوشه جدید", "نام پوشه را وارد کنید:", async name => {
    await api("/api/mkdir", { method: "POST", body: JSON.stringify({ path: joinPath(state.currentPath, name) }) });
    notify("پوشه ساخته شد.", "success");
    await loadDirectory();
  });
});

elements.newFileButton.addEventListener("click", () => {
  openInputDialog("ساخت فایل جدید", "نام فایل را وارد کنید:", async name => {
    await api("/api/create-file", { method: "POST", body: JSON.stringify({ path: joinPath(state.currentPath, name) }) });
    notify("فایل ساخته شد.", "success");
    await loadDirectory();
  });
});

/* -------------------------------- Upload -------------------------------- */

elements.uploadInput.addEventListener("change", async () => {
  const files = [...(elements.uploadInput.files || [])];
  if (!files.length) return;
  for (const file of files) {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("path", state.currentPath);
    try {
      await api("/api/upload", { method: "POST", body: formData });
      notify(`فایل ${file.name} آپلود شد.`, "success");
    } catch (error) {
      notify(`خطا در آپلود ${file.name}: ${error.message}`, "error");
    }
  }
  elements.uploadInput.value = "";
  await loadDirectory();
});

/* -------------------------------- Rename -------------------------------- */

function openRenameDialog(remotePath, oldName) {
  openInputDialog("تغییر نام", "نام جدید را وارد کنید:", async newName => {
    await api("/api/rename", {
      method: "POST",
      body: JSON.stringify({ oldPath: remotePath, newPath: joinPath(state.currentPath, newName) })
    });
    notify("نام تغییر کرد.", "success");
    await loadDirectory();
  }, oldName);
  $("dialogInput").select();
}

/* -------------------------------- Delete -------------------------------- */

function openDeleteDialog(remotePath, name, isDirectory) {
  showDialog("تأیید حذف", `<p>آیا از حذف ${isDirectory ? "پوشه" : "فایل"} «${escapeHtml(name)}» مطمئن هستید؟</p>`, async () => {
    await api("/api/delete", { method: "POST", body: JSON.stringify({ path: remotePath }) });
    notify("مورد انتخاب‌شده حذف شد.", "success");
    await loadDirectory();
  }, "حذف");
}

/* ------------------------------- CHMOD -------------------------------- */

function openChmodDialog(remotePath, name, permissions) {
  const mode = permissions ? String(permissions) : "0644";
  showDialog("تغییر دسترسی فایل", `
    <p>دسترسی جدید برای «${escapeHtml(name)}» را وارد کنید.</p>
    <input id="chmodInput" type="text" inputmode="numeric" maxlength="4" value="${escapeHtml(mode)}" placeholder="مثلاً 0644">
    <p class="dialog-hint">نمونه: 0644 برای فایل و 0755 برای پوشه.</p>
  `, async () => {
    const value = $("chmodInput").value.trim();
    if (!/^[0-7]{3,4}$/.test(value)) { notify("دسترسی باید یک عدد معتبر اکتال باشد.", "error"); return false; }
    await api("/api/chmod", { method: "POST", body: JSON.stringify({ path: remotePath, mode: value }) });
    notify("دسترسی تغییر کرد.", "success");
    await loadDirectory();
  }, "اعمال تغییرات");
}

/* ---------------------------- Copy / Move ---------------------------- */

function openDestinationDialog(operation) {
  const isCopy = operation === "copy";
  const title = isCopy ? "کپی موارد انتخاب‌شده" : "انتقال موارد انتخاب‌شده";
  const description = isCopy
    ? "مسیر پوشه مقصد را وارد کنید. فایل‌ها و پوشه‌ها با نام فعلی در مقصد کپی می‌شوند."
    : "مسیر پوشه مقصد را وارد کنید. موارد انتخاب‌شده به مقصد منتقل می‌شوند.";

  showDialog(title, `
    <p>${description}</p>
    <input id="destinationPath" type="text" dir="ltr" value="${escapeHtml(state.currentPath)}" placeholder="/public_html/images">
    <p class="dialog-hint">برای پوشه اصلی FTP از / استفاده کنید.</p>
  `, async () => {
    const destinationValue = $("destinationPath").value.trim();
    if (!destinationValue) { notify("مسیر مقصد را وارد کنید.", "error"); return false; }
    const destination = normalizePath(destinationValue);
    const paths = [...state.selectedPaths];
    const result = await api(`/api/files/${operation}`, {
      method: "POST",
      body: JSON.stringify({ paths, destination })
    });
    notify(isCopy ? `${result.copied} مورد کپی شد.` : `${result.moved} مورد منتقل شد.`, "success");
    await loadDirectory(state.currentPath);
  }, isCopy ? "شروع کپی" : "شروع انتقال");
}

elements.copySelectedButton.addEventListener("click", () => openDestinationDialog("copy"));
elements.moveSelectedButton.addEventListener("click", () => openDestinationDialog("move"));

/* ----------------------------- Bulk Delete ----------------------------- */

elements.deleteSelectedButton.addEventListener("click", () => {
  const count = state.selectedPaths.size;
  if (!count) return;
  showDialog("حذف گروهی", `<p>تعداد <strong>${count}</strong> مورد انتخاب شده است. حذف پوشه‌ها به‌صورت بازگشتی انجام می‌شود. این عملیات قابل بازگشت نیست.</p>`, async () => {
    const result = await api("/api/files/delete", {
      method: "POST",
      body: JSON.stringify({ paths: [...state.selectedPaths] })
    });
    notify(`${result.deleted} مورد حذف شد.`, "success");
    await loadDirectory(state.currentPath);
  }, "حذف دائمی");
});

/* ------------------------------ Archive ------------------------------ */

elements.archiveSelectedButton.addEventListener("click", () => {
  if (!state.selectedPaths.size) return;
  showDialog("فشرده‌سازی موارد انتخاب‌شده", `
    <p>نام فایل آرشیو را وارد و قالب موردنظر را انتخاب کنید. آرشیو در مسیر فعلی FTP ذخیره می‌شود.</p>
    <label for="archiveName">نام آرشیو</label>
    <input id="archiveName" type="text" dir="ltr" value="backup" autocomplete="off">
    <label for="archiveFormat">قالب فشرده‌سازی</label>
    <select id="archiveFormat">
      <option value="zip">ZIP (.zip)</option>
      <option value="tar">TAR (.tar)</option>
      <option value="tar.bz2">TAR + BZIP2 (.tar.bz2)</option>
    </select>
    <p class="dialog-hint">سقف فعلی آرشیو: ۱۰۰ مگابایت داده ورودی و ۱۲۰ مگابایت خروجی.</p>
  `, async () => {
    const filename = $("archiveName").value.trim();
    const format = $("archiveFormat").value;
    if (!filename) { notify("نام آرشیو را وارد کنید.", "error"); return false; }
    setLoading(elements.dialogConfirmButton, true, "در حال ساخت آرشیو...");
    try {
      const result = await api("/api/archive", {
        method: "POST",
        body: JSON.stringify({
          paths: [...state.selectedPaths],
          destination: state.currentPath,
          filename,
          format
        })
      });
      notify(`آرشیو ${result.filename} ساخته شد.`, "success");
      await loadDirectory(state.currentPath);
      return true;
    } finally {
      setLoading(elements.dialogConfirmButton, false);
    }
  }, "ساخت آرشیو");
});

/* ---------------------------- File Editor ---------------------------- */

async function openEditor(remotePath) {
  try {
    const result = await api(`/api/read?path=${encodeURIComponent(remotePath)}`);
    state.editingFile = remotePath;
    elements.editorFileName.textContent = remotePath;
    elements.editorContent.value = result.content ?? "";
    openModal(elements.editorModal);
  } catch (error) {
    notify(error.message, "error");
  }
}

elements.saveFileButton.addEventListener("click", async () => {
  if (!state.editingFile) return;
  setLoading(elements.saveFileButton, true, "در حال ذخیره...");
  try {
    await api("/api/save", {
      method: "POST",
      body: JSON.stringify({ path: state.editingFile, content: elements.editorContent.value })
    });
    closeModal(elements.editorModal);
    state.editingFile = null;
    notify("فایل ذخیره شد.", "success");
    await loadDirectory();
  } catch (error) {
    notify(error.message, "error");
  } finally {
    setLoading(elements.saveFileButton, false);
  }
});

/* -------------------------------- Download -------------------------------- */

function downloadFile(remotePath) {
  const link = document.createElement("a");
  link.href = `/api/download?path=${encodeURIComponent(remotePath)}`;
  link.download = remotePath.split("/").pop() || "download";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

/* -------------------------------- Keyboard -------------------------------- */

document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    closeModal(elements.editorModal);
    closeModal(elements.dialogModal);
  }
});

initialize();
