/**
 * CYBERSHIELD – Interactive Cybersecurity Frontend Controller
 * Handles drag-and-drop file uploads, AJAX encrypt/decrypt/integrity calls,
 * clipboard actions, client-side key export, history filters, and SHA-256 live demo.
 */

(function () {
  "use strict";

  const csrfToken =
    document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";

  // ------------------------------------------------------------------------
  // Utilities
  // ------------------------------------------------------------------------

  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    const dotColor =
      type === "success" ? "#22c55e" : type === "error" ? "#ef4444" : "#38bdf8";

    const dot = document.createElement("span");
    dot.style.cssText = `width:9px;height:9px;border-radius:50%;background:${dotColor};flex-shrink:0;`;

    const text = document.createElement("span");
    text.textContent = message;

    toast.appendChild(dot);
    toast.appendChild(text);
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transition = "opacity 0.25s ease";
      setTimeout(() => toast.remove(), 260);
    }, 4200);
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function copyText(text, successMsg = "Copied to clipboard") {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg, "success");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(successMsg, "success");
    }
  }

  // ------------------------------------------------------------------------
  // Mobile Sidebar & Password Toggles
  // ------------------------------------------------------------------------

  const sidebar = document.getElementById("sidebar");
  const mobileBtn = document.getElementById("mobile-menu-btn");
  if (mobileBtn && sidebar) {
    mobileBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
    document.addEventListener("click", (e) => {
      if (
        sidebar.classList.contains("open") &&
        !sidebar.contains(e.target) &&
        !mobileBtn.contains(e.target)
      ) {
        sidebar.classList.remove("open");
      }
    });
  }

  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
    });
  });

  // Registration password strength meter
  const regPassword = document.getElementById("reg-password");
  const strengthFill = document.getElementById("strength-fill");
  const strengthText = document.getElementById("strength-text");
  if (regPassword && strengthFill && strengthText) {
    regPassword.addEventListener("input", () => {
      const val = regPassword.value;
      let score = 0;
      if (val.length >= 8) score++;
      if (/[A-Z]/.test(val)) score++;
      if (/[a-z]/.test(val)) score++;
      if (/[0-9]/.test(val)) score++;
      if (/[^A-Za-z0-9]/.test(val)) score++;

      const widths = ["0%", "25%", "45%", "70%", "88%", "100%"];
      const colors = ["#64748b", "#ef4444", "#f59e0b", "#38bdf8", "#10b981", "#22c55e"];
      const labels = ["Enter a strong password", "Weak", "Fair", "Good", "Strong", "Very Strong"];
      strengthFill.style.width = widths[score];
      strengthFill.style.background = colors[score];
      strengthText.textContent = labels[score];
    });
  }

  // ------------------------------------------------------------------------
  // Reusable Drag-and-Drop Binder
  // ------------------------------------------------------------------------

  function bindDropzone({ dropzoneId, inputId, previewId, nameId, sizeId, clearId, onFileChange }) {
    const dropzone = document.getElementById(dropzoneId);
    const input = document.getElementById(inputId);
    const preview = document.getElementById(previewId);
    const nameEl = document.getElementById(nameId);
    const sizeEl = document.getElementById(sizeId);
    const clearBtn = document.getElementById(clearId);

    if (!dropzone || !input) return null;

    let selectedFile = null;

    function updatePreview(file) {
      selectedFile = file || null;
      if (selectedFile && preview && nameEl && sizeEl) {
        nameEl.textContent = selectedFile.name;
        sizeEl.textContent = formatBytes(selectedFile.size);
        preview.classList.remove("hidden");
      } else if (preview) {
        preview.classList.add("hidden");
      }
      if (onFileChange) onFileChange(selectedFile);
    }

    dropzone.addEventListener("click", () => input.click());
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("drag-over");
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("drag-over");
      if (e.dataTransfer?.files?.length) {
        const dt = new DataTransfer();
        dt.items.add(e.dataTransfer.files[0]);
        input.files = dt.files;
        updatePreview(e.dataTransfer.files[0]);
      }
    });

    input.addEventListener("change", () => {
      updatePreview(input.files?.[0] || null);
    });

    if (clearBtn) {
      clearBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        input.value = "";
        updatePreview(null);
      });
    }

    return {
      getFile: () => selectedFile || input.files?.[0] || null,
      clear: () => {
        input.value = "";
        updatePreview(null);
      },
    };
  }

  // ------------------------------------------------------------------------
  // ENCRYPTION PAGE LOGIC
  // ------------------------------------------------------------------------

  const encryptForm = document.getElementById("encrypt-form");
  if (encryptForm) {
    const dz = bindDropzone({
      dropzoneId: "encrypt-dropzone",
      inputId: "encrypt-file-input",
      previewId: "encrypt-preview",
      nameId: "encrypt-file-name",
      sizeId: "encrypt-file-size",
      clearId: "encrypt-clear-file",
    });

    const submitBtn = document.getElementById("encrypt-submit-btn");
    const errorBox = document.getElementById("encrypt-error-box");
    const resultCard = document.getElementById("encrypt-result-card");
    const keyDisplay = document.getElementById("encrypt-key-display");
    const toggleKeyBtn = document.getElementById("toggle-generated-key");
    const copyKeyBtn = document.getElementById("copy-generated-key");
    const saveKeyBtn = document.getElementById("save-key-file-btn");
    const hashDisplay = document.getElementById("encrypt-hash-display");
    const copyHashBtn = document.getElementById("copy-pre-hash");
    const downloadEncBtn = document.getElementById("download-encrypted-btn");
    const metaSummary = document.getElementById("encrypt-meta-summary");

    let rawKey = "";
    let keyRevealed = false;
    let encryptedFilename = "";

    function renderKeyText() {
      if (!keyDisplay) return;
      keyDisplay.textContent = keyRevealed ? rawKey : "•".repeat(32) + rawKey.slice(-8);
      if (toggleKeyBtn) {
        toggleKeyBtn.textContent = keyRevealed ? "Hide Key" : "Reveal Key";
      }
    }

    if (toggleKeyBtn) {
      toggleKeyBtn.addEventListener("click", () => {
        keyRevealed = !keyRevealed;
        renderKeyText();
      });
    }

    if (copyKeyBtn) {
      copyKeyBtn.addEventListener("click", () => {
        copyText(rawKey, "256-bit AES key copied to clipboard.");
      });
    }

    if (saveKeyBtn) {
      saveKeyBtn.addEventListener("click", () => {
        if (!rawKey) return;
        const content = [
          "CYBERSHIELD - AES-256-GCM DECRYPTION KEY",
          "========================================",
          `Encrypted File : ${encryptedFilename}`,
          `AES-256 Key    : ${rawKey}`,
          `Pre-SHA-256    : ${hashDisplay?.textContent || ""}`,
          "",
          "KEEP THIS FILE CONFIDENTIAL. CyberShield never stores keys on the server.",
        ].join("\n");
        const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${encryptedFilename}.key.txt`;
        a.click();
        URL.revokeObjectURL(url);
        showToast("Key backup saved locally via browser.", "success");
      });
    }

    if (copyHashBtn) {
      copyHashBtn.addEventListener("click", () => {
        copyText(hashDisplay?.textContent || "", "SHA-256 digest copied.");
      });
    }

    encryptForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.classList.add("hidden");
      resultCard.classList.add("hidden");

      const file = dz?.getFile();
      if (!file) {
        errorBox.textContent = "Please choose or drag a file to encrypt first.";
        errorBox.classList.remove("hidden");
        return;
      }

      const formData = new FormData();
      formData.append("file", file);

      submitBtn.disabled = true;
      submitBtn.innerHTML = `<span class="spinner"></span> Encrypting with AES-256-GCM...`;

      try {
        const res = await fetch("/api/encrypt", {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
          body: formData,
        });
        const data = await res.json();

        if (!res.ok || !data.ok) {
          throw new Error(data.error || "Encryption failed.");
        }

        rawKey = data.encryption_key;
        keyRevealed = false;
        encryptedFilename = data.encrypted_filename;
        renderKeyText();

        hashDisplay.textContent = data.pre_sha256;
        downloadEncBtn.href = data.download_url;
        metaSummary.innerHTML = `
          <div><span style="color:var(--text-muted)">Original File:</span> <strong>${escapeHtml(data.filename)}</strong> (${formatBytes(data.original_size)})</div>
          <div><span style="color:var(--text-muted)">Encrypted Output:</span> <strong>${escapeHtml(data.encrypted_filename)}</strong> (${formatBytes(data.encrypted_size)})</div>
          <div><span style="color:var(--text-muted)">Cipher Suite:</span> <span class="badge badge-blue">${escapeHtml(data.algorithm)}</span> <span class="badge badge-green">128-bit Auth Tag</span></div>
        `;

        resultCard.classList.remove("hidden");
        showToast("File encrypted successfully with AES-256-GCM.", "success");
      } catch (err) {
        errorBox.textContent = err.message;
        errorBox.classList.remove("hidden");
        showToast(err.message, "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Encrypt File Now";
      }
    });
  }

  // ------------------------------------------------------------------------
  // DECRYPTION PAGE LOGIC
  // ------------------------------------------------------------------------

  const decryptForm = document.getElementById("decrypt-form");
  if (decryptForm) {
    const dz = bindDropzone({
      dropzoneId: "decrypt-dropzone",
      inputId: "decrypt-file-input",
      previewId: "decrypt-preview",
      nameId: "decrypt-file-name",
      sizeId: "decrypt-file-size",
      clearId: "decrypt-clear-file",
    });

    const submitBtn = document.getElementById("decrypt-submit-btn");
    const keyInput = document.getElementById("decrypt-key-input");
    const expectedHashInput = document.getElementById("decrypt-expected-hash");
    const errorBox = document.getElementById("decrypt-error-box");
    const resultCard = document.getElementById("decrypt-result-card");
    const integrityBanner = document.getElementById("decrypt-integrity-banner");
    const preHashEl = document.getElementById("decrypt-pre-hash");
    const postHashEl = document.getElementById("decrypt-post-hash");
    const metaEl = document.getElementById("decrypt-meta-summary");
    const downloadDecBtn = document.getElementById("download-decrypted-btn");

    decryptForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.classList.add("hidden");
      resultCard.classList.add("hidden");

      const file = dz?.getFile();
      if (!file) {
        errorBox.textContent = "Please upload an encrypted (.enc) file.";
        errorBox.classList.remove("hidden");
        return;
      }

      const keyVal = (keyInput?.value || "").trim();
      if (!keyVal) {
        errorBox.textContent = "Please enter the 64-character AES-256 decryption key.";
        errorBox.classList.remove("hidden");
        return;
      }

      const formData = new FormData();
      formData.append("file", file);
      formData.append("decryption_key", keyVal);
      if (expectedHashInput?.value?.trim()) {
        formData.append("expected_sha256", expectedHashInput.value.trim());
      }

      submitBtn.disabled = true;
      submitBtn.innerHTML = `<span class="spinner"></span> Verifying Tag & Decrypting...`;

      try {
        const res = await fetch("/api/decrypt", {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
          body: formData,
        });
        const data = await res.json();

        if (!res.ok || !data.ok) {
          throw new Error(data.error || "Decryption failed.");
        }

        preHashEl.textContent = data.pre_sha256;
        postHashEl.textContent = data.post_sha256;
        downloadDecBtn.href = data.download_url;

        metaEl.innerHTML = `
          <div><span style="color:var(--text-muted)">Restored Filename:</span> <strong>${escapeHtml(data.filename)}</strong> (${formatBytes(data.original_size)})</div>
          <div><span style="color:var(--text-muted)">GCM Authentication Tag:</span> <span class="badge badge-green">VERIFIED</span></div>
        `;

        if (data.integrity_verified) {
          integrityBanner.className = "alert alert-success";
          integrityBanner.innerHTML = `<strong>FILE INTEGRITY VERIFIED:</strong> Pre-encryption and post-decryption SHA-256 hashes match 100%. No tampering detected.`;
          showToast("Decrypted and integrity verified!", "success");
        } else {
          integrityBanner.className = "alert alert-error";
          integrityBanner.innerHTML = `<strong>INTEGRITY WARNING:</strong> Post-decryption SHA-256 did not match your supplied external hash!`;
          showToast("Integrity mismatch warning.", "error");
        }

        resultCard.classList.remove("hidden");
      } catch (err) {
        errorBox.innerHTML = `<strong>Security Verification Failed:</strong> ${escapeHtml(err.message)}`;
        errorBox.classList.remove("hidden");
        showToast("Decryption rejected: invalid key or modified file.", "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Verify Tag & Decrypt File";
      }
    });
  }

  // ------------------------------------------------------------------------
  // INTEGRITY VERIFICATION PAGE LOGIC
  // ------------------------------------------------------------------------

  const integrityForm = document.getElementById("integrity-form");
  if (integrityForm) {
    let activeMode = "hash";
    const tabBtns = document.querySelectorAll("[data-integrity-tab]");
    const expectedHashGroup = document.getElementById("integrity-hash-group");
    const secondFileGroup = document.getElementById("integrity-compare-group");
    const expectedHashInput = document.getElementById("integrity-expected-hash");
    const errorBox = document.getElementById("integrity-error-box");
    const resultCard = document.getElementById("integrity-result-card");
    const statusBanner = document.getElementById("integrity-status-banner");
    const hashesContainer = document.getElementById("integrity-hashes-output");
    const submitBtn = document.getElementById("integrity-submit-btn");

    const dzA = bindDropzone({
      dropzoneId: "integrity-dropzone-a",
      inputId: "integrity-file-a",
      previewId: "integrity-preview-a",
      nameId: "integrity-name-a",
      sizeId: "integrity-size-a",
      clearId: "integrity-clear-a",
    });

    const dzB = bindDropzone({
      dropzoneId: "integrity-dropzone-b",
      inputId: "integrity-file-b",
      previewId: "integrity-preview-b",
      nameId: "integrity-name-b",
      sizeId: "integrity-size-b",
      clearId: "integrity-clear-b",
    });

    tabBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeMode = btn.getAttribute("data-integrity-tab");
        tabBtns.forEach((b) => b.classList.toggle("active", b === btn));
        expectedHashGroup.classList.toggle("hidden", activeMode !== "hash");
        secondFileGroup.classList.toggle("hidden", activeMode !== "compare");
        resultCard.classList.add("hidden");
        errorBox.classList.add("hidden");
      });
    });

    integrityForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.classList.add("hidden");
      resultCard.classList.add("hidden");

      const fileA = dzA?.getFile();
      if (!fileA) {
        errorBox.textContent = "Please upload the primary file to inspect.";
        errorBox.classList.remove("hidden");
        return;
      }

      const formData = new FormData();
      formData.append("mode", activeMode);
      formData.append("file", fileA);

      if (activeMode === "compare") {
        const fileB = dzB?.getFile();
        if (!fileB) {
          errorBox.textContent = "Please upload the second file to compare.";
          errorBox.classList.remove("hidden");
          return;
        }
        formData.append("file_b", fileB);
      } else if (expectedHashInput?.value?.trim()) {
        formData.append("expected_sha256", expectedHashInput.value.trim());
      }

      submitBtn.disabled = true;
      submitBtn.innerHTML = `<span class="spinner"></span> Computing SHA-256 Digest...`;

      try {
        const res = await fetch("/api/integrity/verify", {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
          body: formData,
        });
        const data = await res.json();

        if (!res.ok || !data.ok) {
          throw new Error(data.error || "Integrity check failed.");
        }

        if (data.verified === true) {
          statusBanner.className = "alert alert-success";
          statusBanner.innerHTML = `<strong>INTEGRITY VERIFIED:</strong> SHA-256 cryptographic hashes are identical.`;
          showToast("Integrity check passed!", "success");
        } else if (data.verified === false) {
          statusBanner.className = "alert alert-error";
          statusBanner.innerHTML = `<strong>INTEGRITY MISMATCH:</strong> The SHA-256 digests do not match. File has been modified or corrupted.`;
          showToast("Integrity check failed: hash mismatch.", "error");
        } else {
          statusBanner.className = "alert alert-info";
          statusBanner.innerHTML = `<strong>SHA-256 FINGERPRINT GENERATED:</strong> Use this digest to verify the file in the future.`;
          showToast("SHA-256 hash generated.", "success");
        }

        let html = `
          <div style="margin-bottom:12px;">
            <div class="form-label">${data.mode === "compare" ? escapeHtml(data.compare_filename) : escapeHtml(data.filename)} (Computed SHA-256)</div>
            <div class="crypto-box verified-highlight"><span>${escapeHtml(data.actual_hash)}</span></div>
          </div>
        `;
        if (data.expected_hash) {
          html += `
            <div>
              <div class="form-label">${data.mode === "compare" ? escapeHtml(data.filename) : "Expected SHA-256"}</div>
              <div class="crypto-box"><span>${escapeHtml(data.expected_hash)}</span></div>
            </div>
          `;
        }
        hashesContainer.innerHTML = html;
        resultCard.classList.remove("hidden");
      } catch (err) {
        errorBox.textContent = err.message;
        errorBox.classList.remove("hidden");
        showToast(err.message, "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Run SHA-256 Integrity Check";
      }
    });
  }

  // ------------------------------------------------------------------------
  // ACTIVITY HISTORY FILTERING
  // ------------------------------------------------------------------------

  const historyTableBody = document.getElementById("history-table-body");
  if (historyTableBody) {
    const searchInput = document.getElementById("history-search");
    const opFilter = document.getElementById("history-op-filter");
    const statusFilter = document.getElementById("history-status-filter");
    const refreshBtn = document.getElementById("history-refresh-btn");

    async function loadActivities() {
      const params = new URLSearchParams();
      if (opFilter?.value) params.set("operation_type", opFilter.value);
      if (statusFilter?.value) params.set("status", statusFilter.value);
      if (searchInput?.value?.trim()) params.set("search", searchInput.value.trim());

      try {
        const res = await fetch(`/api/activities?${params.toString()}`);
        const data = await res.json();
        if (!data.ok) return;

        if (!data.activities.length) {
          historyTableBody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:32px;">No matching audit log records found.</td></tr>`;
          return;
        }

        historyTableBody.innerHTML = data.activities
          .map((item) => {
            const opBadge =
              item.operation_type === "ENCRYPT"
                ? `<span class="badge badge-blue">ENCRYPT</span>`
                : item.operation_type === "DECRYPT"
                ? `<span class="badge badge-green">DECRYPT</span>`
                : `<span class="badge badge-amber">INTEGRITY</span>`;

            const statusBadge =
              item.status === "SUCCESS"
                ? `<span class="badge badge-green">SUCCESS</span>`
                : `<span class="badge badge-red">FAILED</span>`;

            const intBadge =
              item.integrity_status === "VERIFIED"
                ? `<span class="badge badge-green">VERIFIED</span>`
                : item.integrity_status === "FAILED"
                ? `<span class="badge badge-red">FAILED</span>`
                : item.integrity_status === "RECORDED"
                ? `<span class="badge badge-blue">RECORDED</span>`
                : `<span class="badge badge-muted">N/A</span>`;

            const shortHash = item.sha256_hash
              ? `<span class="hash-chip" title="${escapeHtml(item.sha256_hash)}">${escapeHtml(item.sha256_hash.slice(0, 14))}...</span>`
              : `<span style="color:var(--text-muted)">—</span>`;

            const dateStr = item.created_at
              ? new Date(item.created_at).toLocaleString()
              : "";

            return `
              <tr>
                <td><strong>${escapeHtml(item.filename)}</strong></td>
                <td>${opBadge}</td>
                <td>${statusBadge}</td>
                <td>${intBadge}</td>
                <td class="mono" style="font-size:0.8rem;">${formatBytes(item.file_size)}</td>
                <td>${shortHash}</td>
                <td style="color:var(--text-secondary);font-size:0.82rem;">${escapeHtml(dateStr)}</td>
              </tr>
            `;
          })
          .join("");
      } catch {
        showToast("Could not refresh activity history.", "error");
      }
    }

    let debounceTimer = null;
    searchInput?.addEventListener("input", () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(loadActivities, 260);
    });
    opFilter?.addEventListener("change", loadActivities);
    statusFilter?.addEventListener("change", loadActivities);
    refreshBtn?.addEventListener("click", loadActivities);
  }

  // ------------------------------------------------------------------------
  // SECURITY AWARENESS LIVE SHA-256 AVALANCHE DEMO
  // ------------------------------------------------------------------------

  const avalancheInput = document.getElementById("avalanche-demo-input");
  const avalancheOutput = document.getElementById("avalanche-demo-output");
  if (avalancheInput && avalancheOutput && window.crypto?.subtle) {
    async function updateAvalanche() {
      const encoded = new TextEncoder().encode(avalancheInput.value);
      const buf = await window.crypto.subtle.digest("SHA-256", encoded);
      const hex = Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      avalancheOutput.textContent = hex;
    }
    avalancheInput.addEventListener("input", updateAvalanche);
    updateAvalanche();
  }

  // Global copy delegation for data-copy-target elements
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.getAttribute("data-copy-target"));
      if (target) copyText(target.textContent.trim(), "Copied to clipboard.");
    });
  });
})();
