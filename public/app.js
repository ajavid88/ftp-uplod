"use strict";

const $ = (id) => document.getElementById(id);

const state = {
  csrfToken: "",
  currentPath: "/",
  entries: [],
  editingFile: null,
  dialogAction: null,
  loading: false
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

/* =========================================
   API
========================================= */

async function api(url, options = {}) {
  const headers = new Headers(options.headers || {});

  if (options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }

  if (options.method && options.method.toUpperCase() !== "GET") {
    headers.set("X-CSRF-Token", state.csrfToken);
  }

  const response = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers
  });

  const contentType = response.headers.get("content-type") || "";

  const data = contentType.includes("application/json")
    ? await response.json()
    : null;

  if (!response.ok) {
    if (response.status === 401) {
      showLogin();
    }

    throw new Error(data?.error || `خطای سرور (${response.status})`);
  }

  return data;
}

/* =========================================
   Notifications
========================================= */

function notify(message, type = "info") {
  elements.notification.textContent = message;
  elements.notification.className = `notification show ${type}`;

  clearTimeout(notificationTimer);

  notificationTimer = setTimeout(() => {
    elements.notification.className = "notification";
  }, 3500);
}

/* =========================================
   Views
========================================= */

// مهم: این تابع نباید csrfToken را پاک کند.
// توکن برای درخواست ورود نیز لازم است.

function showLogin() {
  elements.loginView.classList.remove("hidden");
  elements.ftpView.classList.add("hidden");
  elements.managerView.classList.add("hidden");
}

function showFtpForm() {
  elements.loginView.classList.add("hidden");
  elements.ftpView.classList.remove("hidden");
  elements.managerView.classList.add("hidden");
}

function showManager() {
  elements.loginView.classList.add("hidden");
  elements.ftpView.classList.add("hidden");
  elements.managerView.classList.remove("hidden");

  setConnectionStatus(true);
}

function setConnectionStatus(connected) {
  elements.connectionStatus.textContent = connected
    ? "متصل به FTP"
    : "قطع اتصال";

  elements.connectionStatus.classList.toggle("connected", connected);
  elements.connectionStatus.classList.toggle("disconnected", !connected);
}

/* =========================================
   Helpers
========================================= */

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[char]);
}

function formatSize(bytes) {
  const size = Number(bytes) || 0;

  if (size < 1024) return `${size} بایت`;

  if (size < 1024 * 1024) {
    return `${(size / 1024).toFixed(1)} KB`;
  }

  if (size < 1024 * 1024 * 1024) {
    return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  }

  return `${(size / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleString("fa-IR");
}

function normalizePath(path) {
  if (!path) return "/";

  const parts = [];

  for (const part of String(path).split("/")) {
    if (!part || part === ".") continue;

    if (part === "..") {
      parts.pop();
      continue;
    }

    parts.push(part);
  }

  return "/" + parts.join("/");
}

function parentPath(path) {
  const normalized = normalizePath(path);

  if (normalized === "/") return "/";

  const parts = normalized.split("/").filter(Boolean);

  parts.pop();

  return "/" + parts.join("/");
}

function joinPath(base, name) {
  return normalizePath(`${base}/${name}`);
}

function setLoading(button, loading, text) {
  if (!button) return;

  if (loading) {
    button.dataset.originalText = button.textContent;
    button.disabled = true;
    button.textContent = text || "لطفاً صبر کنید...";
  } else {
    button.disabled = false;
    button.textContent =
      button.dataset.originalText || button.textContent;

    delete button.dataset.originalText;
  }
}

/* =========================================
   Initialization
========================================= */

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

/* =========================================
   Login
========================================= */

elements.loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const password = elements.adminPassword.value;

  if (!password) {
    notify("رمز عبور پنل را وارد کنید.", "error");
    return;
  }

  const button = elements.loginForm.querySelector(
    'button[type="submit"]'
  );

  setLoading(button, true, "در حال ورود...");

  try {
    const result = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ password })
    });

    state.csrfToken = result.csrfToken || "";

    elements.adminPassword.value = "";

    notify("ورود موفقیت‌آمیز بود.", "success");

    showFtpForm();

  } catch (error) {
    notify(error.message, "error");

  } finally {
    setLoading(button, false);
  }
});

/* =========================================
   Logout
========================================= */

elements.logoutButton.addEventListener("click", async () => {
  try {
    await api("/api/logout", {
      method: "POST"
    });

    state.csrfToken = "";
    state.entries = [];
    state.currentPath = "/";

    showLogin();

    // دریافت نشست و توکن امنیتی جدید پس از خروج
    const session = await api("/api/session");

    state.csrfToken = session.csrfToken || "";

    notify("از پنل خارج شدید.", "success");

  } catch (error) {
    notify(error.message, "error");
  }
});

/* =========================================
   FTP Connection
========================================= */

elements.connectForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const host = elements.ftpHost.value.trim();
  const username = elements.ftpUsername.value.trim();
  const password = elements.ftpPassword.value;
  const port = Number(elements.ftpPort.value);
  const secure = elements.ftpProtocol.value === "ftps";

  if (!host || !username || !password || !port) {
    notify("تمام اطلاعات اتصال را وارد کنید.", "error");
    return;
  }

  setLoading(elements.connectButton, true, "در حال اتصال...");

  try {
    await api("/api/connect", {
      method: "POST",
      body: JSON.stringify({
        host,
        username,
        password,
        port,
        secure
      })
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

/* =========================================
   FTP Disconnect
========================================= */

elements.disconnectButton.addEventListener("click", async () => {
  try {
    await api("/api/disconnect", {
      method: "POST"
    });

    state.entries = [];
    state.currentPath = "/";

    showFtpForm();

    notify("اتصال FTP قطع شد.", "success");

  } catch (error) {
    notify(error.message, "error");
  }
});

/* =========================================
   Directory Listing
========================================= */

async function loadDirectory(path = state.currentPath) {
  const target = normalizePath(path);

  elements.fileList.innerHTML = `
    <tr>
      <td colspan="5" class="empty-message">
        در حال دریافت فهرست فایل‌ها...
      </td>
    </tr>
  `;

  try {
    const result = await api(
      `/api/list?path=${encodeURIComponent(target)}`
    );

    state.currentPath = result.path || target;

    state.entries = Array.isArray(result.entries)
      ? result.entries
      : [];

    elements.currentPath.value = state.currentPath;

    renderDirectory();

  } catch (error) {
    elements.fileList.innerHTML = `
      <tr>
        <td colspan="5" class="empty-message">
          ${escapeHtml(error.message)}
        </td>
      </tr>
    `;

    notify(error.message, "error");
  }
}

/* =========================================
   Render Files
========================================= */

function renderDirectory() {
  const directories = state.entries.filter(
    item => item.isDirectory
  );

  const files = state.entries.filter(
    item => !item.isDirectory
  );

  const entries = [...directories, ...files];

  elements.fileCount.textContent = `${entries.length} مورد`;

  if (!entries.length) {
    elements.fileList.innerHTML = `
      <tr>
        <td colspan="5" class="empty-message">
          این پوشه خالی است.
        </td>
      </tr>
    `;

    return;
  }

  const parentRow = state.currentPath !== "/"
    ? `
      <tr>
        <td>
          <span class="file-name directory" data-action="parent">
            📁 ..
          </span>
        </td>
        <td>—</td>
        <td>—</td>
        <td>—</td>
        <td>—</td>
      </tr>
    `
    : "";

  const rows = entries.map((item, index) => {
    const name = String(item.name || "");

    const isDirectory = Boolean(item.isDirectory);

    const icon = isDirectory ? "📁" : "📄";

    const type = isDirectory ? "پوشه" : "فایل";

    return `
      <tr data-index="${index}">
        <td>
          <span
            class="file-name ${isDirectory ? "directory" : "file"}"
            data-action="${isDirectory ? "open" : "none"}"
            title="${escapeHtml(name)}"
          >${icon} ${escapeHtml(name)}</span>
        </td>

        <td>${type}</td>

        <td>
          ${isDirectory ? "—" : formatSize(item.size)}
        </td>

        <td>${formatDate(item.modifiedAt)}</td>

        <td>
          <div class="file-actions">

            ${isDirectory ? "" : `
              <button class="button button-secondary"
                data-action="download">
                دانلود
              </button>

              <button class="button button-secondary"
                data-action="edit">
                ویرایش
              </button>
            `}

            <button class="button button-secondary"
              data-action="rename">
              تغییر نام
            </button>

            <button class="button button-secondary"
              data-action="chmod">
              دسترسی
            </button>

            <button class="button button-danger"
              data-action="delete">
              حذف
            </button>

          </div>
        </td>
      </tr>
    `;
  }).join("");

  elements.fileList.innerHTML = parentRow + rows;
}

/* =========================================
   File Actions
========================================= */

elements.fileList.addEventListener("click", async (event) => {
  const target = event.target.closest("[data-action]");

  if (!target) return;

  const action = target.dataset.action;

  if (action === "parent") {
    await loadDirectory(parentPath(state.currentPath));
    return;
  }

  const row = target.closest("tr");

  if (!row || row.dataset.index === undefined) return;

  const item = state.entries[Number(row.dataset.index)];

  if (!item) return;

  const path = joinPath(state.currentPath, item.name);

  switch (action) {
    case "open":
      await loadDirectory(path);
      break;

    case "download":
      downloadFile(path);
      break;

    case "edit":
      await openEditor(path);
      break;

    case "rename":
      openRenameDialog(path, item.name);
      break;

    case "delete":
      openDeleteDialog(path, item.name, item.isDirectory);
      break;

    case "chmod":
      openChmodDialog(path, item.name, item.permissions);
      break;
  }
});

/* =========================================
   Navigation
========================================= */

elements.goPathButton.addEventListener("click", () => {
  loadDirectory(elements.currentPath.value);
});

elements.currentPath.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    loadDirectory(elements.currentPath.value);
  }
});

elements.refreshButton.addEventListener("click", () => {
  loadDirectory(state.currentPath);
});

/* =========================================
   Create Folder
========================================= */

elements.newFolderButton.addEventListener("click", () => {
  openInputDialog(
    "ساخت پوشه جدید",
    "نام پوشه را وارد کنید:",
    async (name) => {

      await api("/api/mkdir", {
        method: "POST",
        body: JSON.stringify({
          path: joinPath(state.currentPath, name)
        })
      });

      notify("پوشه ساخته شد.", "success");

      await loadDirectory();
    }
  );
});

/* =========================================
   Create File
========================================= */

elements.newFileButton.addEventListener("click", () => {
  openInputDialog(
    "ساخت فایل جدید",
    "نام فایل را وارد کنید:",
    async (name) => {

      await api("/api/create-file", {
        method: "POST",
        body: JSON.stringify({
          path: joinPath(state.currentPath, name)
        })
      });

      notify("فایل ساخته شد.", "success");

      await loadDirectory();
    }
  );
});

/* =========================================
   Upload
========================================= */

elements.uploadInput.addEventListener("change", async () => {
  const files = Array.from(
    elements.uploadInput.files || []
  );

  if (!files.length) return;

  for (const file of files) {
    const formData = new FormData();

    formData.append("file", file);
    formData.append("path", state.currentPath);

    try {
      await api("/api/upload", {
        method: "POST",
        body: formData
      });

      notify(`فایل ${file.name} آپلود شد.`, "success");

    } catch (error) {
      notify(
        `خطا در آپلود ${file.name}: ${error.message}`,
        "error"
      );
    }
  }

  elements.uploadInput.value = "";

  await loadDirectory();
});

/* =========================================
   Modals
========================================= */

function openModal(modal) {
  modal.classList.remove("hidden");
}

function closeModal(modal) {
  modal.classList.add("hidden");
}

document.querySelectorAll("[data-close]").forEach((button) => {
  button.addEventListener("click", () => {
    const modal = button.closest(".modal");

    if (modal) closeModal(modal);
  });
});

document.querySelectorAll(".modal").forEach((modal) => {
  modal.addEventListener("click", (event) => {
    if (event.target === modal) {
      closeModal(modal);
    }
  });
});

/* =========================================
   Input Dialog
========================================= */

function openInputDialog(title, description, callback) {
  elements.dialogTitle.textContent = title;

  elements.dialogBody.innerHTML = `
    <p>${escapeHtml(description)}</p>
    <input
      id="dialogInput"
      type="text"
      autocomplete="off"
    >
  `;

  state.dialogAction = async () => {
    const input = $("dialogInput");

    const value = input.value.trim();

    if (!value) {
      notify("مقدار را وارد کنید.", "error");
      return false;
    }

    await callback(value);

    return true;
  };

  elements.dialogConfirmButton.textContent = "تأیید";

  openModal(elements.dialogModal);

  $("dialogInput").focus();
}

/* =========================================
   Rename
========================================= */

function openRenameDialog(path, oldName) {
  openInputDialog(
    "تغییر نام",
    "نام جدید را وارد کنید:",
    async (newName) => {

      await api("/api/rename", {
        method: "POST",
        body: JSON.stringify({
          oldPath: path,
          newPath: joinPath(state.currentPath, newName)
        })
      });

      notify("نام تغییر کرد.", "success");

      await loadDirectory();
    }
  );

  $("dialogInput").value = oldName;

  $("dialogInput").select();
}

/* =========================================
   Delete
========================================= */

function openDeleteDialog(path, name, isDirectory) {
  elements.dialogTitle.textContent = "تأیید حذف";

  elements.dialogBody.textContent =
    `آیا از حذف ${isDirectory ? "پوشه" : "فایل"} «${name}» مطمئن هستید؟`;

  state.dialogAction = async () => {
    await api("/api/delete", {
      method: "POST",
      body: JSON.stringify({ path })
    });

    notify("مورد انتخاب‌شده حذف شد.", "success");

    await loadDirectory();

    return true;
  };

  elements.dialogConfirmButton.textContent = "حذف";

  openModal(elements.dialogModal);
}

/* =========================================
   CHMOD
========================================= */

function openChmodDialog(path, name, permissions) {
  const currentPermissions = permissions
    ? String(permissions)
    : "0644";

  elements.dialogTitle.textContent = "تغییر دسترسی فایل";

  elements.dialogBody.innerHTML = `
    <p>
      دسترسی جدید برای «${escapeHtml(name)}» را وارد کنید.
    </p>

    <input
      id="chmodInput"
      type="text"
      inputmode="numeric"
      maxlength="4"
      value="${escapeHtml(currentPermissions)}"
      placeholder="مثلاً 0644"
    >

    <p>
      نمونه: 0644 برای فایل و 0755 برای پوشه.
    </p>
  `;

  state.dialogAction = async () => {
    const mode = $("chmodInput").value.trim();

    if (!/^[0-7]{3,4}$/.test(mode)) {
      notify(
        "دسترسی باید یک عدد معتبر اکتال باشد.",
        "error"
      );

      return false;
    }

    await api("/api/chmod", {
      method: "POST",
      body: JSON.stringify({ path, mode })
    });

    notify("دسترسی تغییر کرد.", "success");

    await loadDirectory();

    return true;
  };

  elements.dialogConfirmButton.textContent = "اعمال تغییرات";

  openModal(elements.dialogModal);
}

/* =========================================
   Dialog Confirmation
========================================= */

elements.dialogConfirmButton.addEventListener("click", async () => {
  if (!state.dialogAction) return;

  setLoading(
    elements.dialogConfirmButton,
    true,
    "در حال اجرا..."
  );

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

/* =========================================
   File Editor
========================================= */

async function openEditor(path) {
  try {
    const result = await api(
      `/api/read?path=${encodeURIComponent(path)}`
    );

    state.editingFile = path;

    elements.editorFileName.textContent = path;

    elements.editorContent.value = result.content ?? "";

    openModal(elements.editorModal);

  } catch (error) {
    notify(error.message, "error");
  }
}

/* =========================================
   Save File
========================================= */

elements.saveFileButton.addEventListener("click", async () => {
  if (!state.editingFile) return;

  setLoading(
    elements.saveFileButton,
    true,
    "در حال ذخیره..."
  );

  try {
    await api("/api/save", {
      method: "POST",
      body: JSON.stringify({
        path: state.editingFile,
        content: elements.editorContent.value
      })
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

/* =========================================
   Download
========================================= */

function downloadFile(path) {
  const url =
    `/api/download?path=${encodeURIComponent(path)}`;

  const link = document.createElement("a");

  link.href = url;

  link.download = path.split("/").pop() || "download";

  document.body.appendChild(link);

  link.click();

  link.remove();
}

/* =========================================
   Keyboard
========================================= */

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    closeModal(elements.editorModal);
    closeModal(elements.dialogModal);
  }
});

/* =========================================
   Start Application
========================================= */

initialize();
