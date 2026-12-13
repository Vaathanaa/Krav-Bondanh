/* ============================================================
   Krav-Bondanh - browser behaviour
   - "New file" button and drag-and-drop upload with progress bar
   - live search filter on the file list
   - delete confirmation
   Config (CSRF token, upload URL) comes from data attributes on #main.
   ============================================================ */
(function () {
  "use strict";

  const main = document.getElementById("main");
  if (!main) return;

  const CSRF = main.dataset.csrf;
  const UPLOAD_URL = main.dataset.uploadUrl;

  const picker = document.getElementById("picker");
  const drop = document.getElementById("drop");
  const toast = document.getElementById("toast");
  const bar = document.getElementById("bar");
  const msg = document.getElementById("msg");
  const newBtn = document.getElementById("newBtn");
  const search = document.getElementById("q");

  /* ---------- upload ---------- */
  const workerUrl = new URL("encrypt-upload.js", document.currentScript.src);
  let uploading = false;

  function encryptFile(worker, file) {
    return new Promise((resolve, reject) => {
      worker.onerror = reject;
      worker.onmessage = ({ data }) => {
        if (data.ciphertext) resolve(data);
        else bar.value = data.percent;
      };
      worker.postMessage({ file, uploadKey: main.dataset.uploadKey });
    });
  }

  async function upload(list) {
    const files = Array.from(list);
    if (!files.length || uploading) return;
    toast.classList.add("visible");
    bar.value = 0;
    const limit = Number(main.dataset.uploadLimit);
    const encryptedSize = files.reduce((total, file) => {
      const records = Math.floor(file.size / (1024 * 1024)) + 1;
      return total + file.size + 32 + 16 * records;
    }, 0);
    if (encryptedSize >= limit) {
      msg.textContent = "This selection exceeds the upload limit. Choose fewer or smaller files.";
      picker.value = "";
      return;
    }
    uploading = true;
    picker.value = "";
    newBtn.disabled = true;
    const fd = new FormData();
    let worker;
    try {
      worker = new Worker(workerUrl);
      for (const file of files) {
        bar.value = 0;
        msg.textContent = "Encrypting " + file.name;
        const { ciphertext, checksum, filename } = await encryptFile(worker, file);
        fd.append("sha256", checksum);
        fd.append("files", ciphertext, filename);
      }
    } catch {
      msg.textContent = "Could not encrypt files. Reload the page and retry.";
      uploading = false;
      newBtn.disabled = false;
      return;
    } finally {
      if (worker) worker.terminate();
    }

    const xhr = new XMLHttpRequest();
    xhr.open("POST", UPLOAD_URL);
    xhr.setRequestHeader("X-CSRF", CSRF);
    xhr.responseType = "json";

    bar.value = 0;
    msg.textContent = "Uploading " + files.length + " encrypted file(s)";

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) bar.value = 100 * e.loaded / e.total;
    };
    xhr.upload.onload = () => { msg.textContent = "Decrypting, verifying and saving files…"; };
    xhr.onload = () => {
      const type = xhr.getResponseHeader("Content-Type") || "";
      if (xhr.status === 200 && type.includes("application/json") && xhr.response?.saved) {
        location.reload();
      } else if (xhr.status === 422) {
        msg.textContent = xhr.response?.error || "Upload verification failed. Select the files and retry.";
      } else if (xhr.status === 400) {
        msg.textContent = "Upload failed: session token expired - reload the page";
      } else if (xhr.status === 413) {
        msg.textContent = xhr.response?.error || "The selection exceeds the server upload limit.";
      } else if (xhr.status === 200) {
        msg.textContent = "Upload failed: session expired - sign in again";
      } else {
        msg.textContent = "Upload failed (" + xhr.status + ")";
      }
    };
    xhr.onerror = () => { msg.textContent = "Upload failed: connection lost"; };
    xhr.onloadend = () => { uploading = false; newBtn.disabled = false; };
    xhr.send(fd);
  }

  if (newBtn && picker) {
    newBtn.onclick = () => picker.click();
    picker.onchange = () => upload(picker.files);
  }

  /* ---------- drag and drop ---------- */
  if (drop) {
    let depth = 0;

    addEventListener("dragenter", (e) => {
      e.preventDefault();
      depth++;
      drop.classList.add("on");
    });
    addEventListener("dragleave", () => {
      if (--depth <= 0) { depth = 0; drop.classList.remove("on"); }
    });
    addEventListener("dragover", (e) => e.preventDefault());
    addEventListener("drop", (e) => {
      e.preventDefault();
      depth = 0;
      drop.classList.remove("on");
      upload(e.dataTransfer.files);
    });
  }

  /* ---------- search filter ---------- */
  if (search) {
    search.oninput = (e) => {
      const q = e.target.value.toLowerCase();
      document.querySelectorAll("tr.row").forEach((row) => {
        row.style.display = row.dataset.name.includes(q) ? "" : "none";
      });
    };

    /* press "/" to jump to search, Escape to clear it */
    addEventListener("keydown", (e) => {
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
      if (e.key === "/" && !typing) {
        e.preventDefault();
        search.focus();
      } else if (e.key === "Escape" && document.activeElement === search) {
        search.value = "";
        search.dispatchEvent(new Event("input"));
      }
    });
  }

  /* ---------- open folder from anywhere on its row ---------- */
  document.querySelectorAll("tr.folder-row[data-href]").forEach((row) => {
    const open = () => location.assign(row.dataset.href);
    row.addEventListener("click", (e) => {
      if (!e.target.closest("a, button, form")) open();
    });
  });

  /* ---------- delete confirmation ---------- */
  document.querySelectorAll("form.delete-form").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!confirm('Move "' + form.dataset.name + '" to the recycle bin?')) e.preventDefault();
    });
  });
  document.querySelectorAll("form.permanent-delete-form").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!confirm('Permanently delete "' + form.dataset.name + '"? This cannot be undone.')) {
        e.preventDefault();
      }
    });
  });
})();
