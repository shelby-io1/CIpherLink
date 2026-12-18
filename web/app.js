const pages = [...document.querySelectorAll(".page")];
const navLinks = [...document.querySelectorAll(".nav-link")];
let users = {};

function showNotice(element, message, kind = "") {
  element.textContent = message;
  element.className = `notice ${kind}`.trim();
  element.hidden = false;
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const type = response.headers.get("content-type") || "";
  const isDownload = response.headers.has("content-disposition");
  if (!response.ok) {
    const payload = type.includes("json") ? await response.json() : { error: await response.text() };
    throw new Error(payload.error || "The request could not be completed.");
  }
  // Bundle downloads are JSON files too, but their body must remain unread
  // until the caller consumes it as a Blob for the browser download.
  return { response, payload: !isDownload && type.includes("json") ? await response.json() : null };
}

function setPage(name) {
  pages.forEach((page) => page.classList.toggle("active", page.id === `page-${name}`));
  navLinks.forEach((link) => {
    const active = link.dataset.page === name;
    link.classList.toggle("active", active);
    link.setAttribute("aria-current", active ? "page" : "false");
  });
  if (name === "audit") loadAudit();
}

navLinks.forEach((link) => link.addEventListener("click", () => setPage(link.dataset.page)));

function populateUsers() {
  const selects = ["sender", "receiver", "decrypt-receiver"].map((id) => document.getElementById(id));
  selects.forEach((select) => {
    const previous = select.value;
    select.replaceChildren();
    Object.entries(users).forEach(([id, user]) => {
      const option = document.createElement("option");
      option.value = id;
      option.textContent = `${user.name} · ${user.roll}`;
      select.append(option);
    });
    if ([...select.options].some((option) => option.value === previous)) select.value = previous;
  });
  if (selects[0].value === selects[1].value && selects[1].options.length > 1) selects[1].selectedIndex = 1;
}

async function refreshStatus() {
  const { payload } = await api("/api/status");
  users = payload.users;
  populateUsers();
  const label = document.getElementById("identity-status");
  const dot = document.querySelector(".status-dot");
  label.textContent = payload.ready ? "Identities ready" : "Setup required";
  dot.classList.toggle("ready", payload.ready);
  document.getElementById("setup-button").textContent = payload.ready ? "Identities ready" : "Initialize identities";
  document.getElementById("setup-button").disabled = payload.ready;
}

document.getElementById("setup-button").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  button.textContent = "Initializing…";
  try {
    const { payload } = await api("/api/initialize", { method: "POST" });
    await refreshStatus();
    showNotice(document.getElementById("encrypt-notice"), payload.message, "success");
  } catch (error) {
    button.disabled = false;
    button.textContent = "Initialize identities";
    showNotice(document.getElementById("encrypt-notice"), error.message, "error");
  }
});

document.getElementById("source-file").addEventListener("change", (event) => {
  document.getElementById("source-name").textContent = event.target.files[0]?.name || "No file selected";
});
document.getElementById("bundle-file").addEventListener("change", (event) => {
  document.getElementById("bundle-name").textContent = event.target.files[0]?.name || "No bundle selected";
});

function filenameFrom(response, fallback) {
  const disposition = response.headers.get("content-disposition") || "";
  const encoded = disposition.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
  if (encoded) return decodeURIComponent(encoded);
  return disposition.match(/filename="?([^";]+)"?/i)?.[1] || fallback;
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.getElementById("encrypt-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type=submit]");
  const notice = document.getElementById("encrypt-notice");
  button.disabled = true;
  button.textContent = "Encrypting file…";
  try {
    const { response } = await api("/api/encrypt", { method: "POST", body: new FormData(form) });
    saveBlob(await response.blob(), filenameFrom(response, "encrypted-share.sfs"));
    showNotice(notice, `Encrypted bundle downloaded. Plaintext SHA-256: ${response.headers.get("X-Plaintext-SHA256")}`, "success");
  } catch (error) {
    showNotice(notice, error.message, "error");
  } finally {
    button.disabled = false;
    button.innerHTML = 'Encrypt and download bundle <span aria-hidden="true">→</span>';
  }
});

document.getElementById("decrypt-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type=submit]");
  const notice = document.getElementById("decrypt-notice");
  button.disabled = true;
  button.textContent = "Verifying bundle…";
  try {
    const { response } = await api("/api/decrypt", { method: "POST", body: new FormData(form) });
    saveBlob(await response.blob(), filenameFrom(response, "verified-file"));
    const sender = users[response.headers.get("X-Verified-Sender")]?.name || "Registered sender";
    showNotice(notice, `Verified and decrypted from ${sender}. ${response.headers.get("X-Verification")}. SHA-256: ${response.headers.get("X-Verified-SHA256")}`, "success");
  } catch (error) {
    showNotice(notice, error.message, "error");
  } finally {
    button.disabled = false;
    button.innerHTML = 'Verify and decrypt <span aria-hidden="true">→</span>';
  }
});

document.getElementById("classical-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  const target = document.getElementById("classical-result");
  try {
    const { payload } = await api("/api/classical", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
    target.textContent = `Encrypted: ${payload.encrypted}\nDecrypted: ${payload.decrypted}\nRound trip: ${payload.passed ? "PASS" : "FAIL"}`;
    target.hidden = false;
  } catch (error) { target.textContent = error.message; target.hidden = false; }
});

const demoRenderers = {
  ecdh: (x) => `ECDH over P-256\nAlice key: ${x.alice}\nBob key:   ${x.bob}\nMatch: ${x.match}`,
  elgamal: (x) => `Educational ElGamal example\np = ${x.p}, g = ${x.g}\nPublic key: ${x.public}\nCiphertext: (${x.ciphertext.join(", ")})\nRecovered message: ${x.recovered}\nRound trip: ${x.passed ? "PASS" : "FAIL"}`,
  math: (x) => `GCD(252, 198) = ${x.gcd}\n7^128 mod 13 = ${x.modular_exponent}\n17⁻¹ mod 3120 = ${x.inverse}\nInverse check = ${x.check}`,
  security: (x) => `Wrong AES key rejected: ${x.checks[0] ? "PASS" : "FAIL"}\nModified ciphertext rejected: ${x.checks[1] ? "PASS" : "FAIL"}\nInvalid signature rejected: ${x.checks[2] ? "PASS" : "FAIL"}\nEdited audit record detected: ${x.checks[3] ? "PASS" : "FAIL"}\nOverall: ${x.passed ? "PASS" : "FAIL"}`,
  substitution: (x) => `Attacker recovers the file key: ${x.attacker_recovers_key}\nIntended recipient rejects the substituted key: ${x.receiver_rejects}\n\nCertificate authentication binds identities to public keys.`,
};
document.querySelectorAll("[data-demo]").forEach((button) => button.addEventListener("click", async () => {
  const output = document.getElementById("demo-result");
  button.disabled = true;
  try {
    const { payload } = await api(`/api/demo/${button.dataset.demo}`, { method: "POST" });
    output.textContent = demoRenderers[button.dataset.demo](payload);
    output.hidden = false;
  } catch (error) { output.textContent = error.message; output.hidden = false; }
  finally { button.disabled = false; }
}));

async function loadAudit() {
  const summary = document.getElementById("audit-summary");
  const body = document.getElementById("audit-records");
  try {
    const { payload } = await api("/api/audit");
    summary.textContent = payload.detail;
    summary.classList.toggle("valid", payload.valid);
    body.replaceChildren();
    if (!payload.records.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "empty-row";
      cell.textContent = "No transfer records yet.";
      row.append(cell);
      body.append(row);
      return;
    }
    [...payload.records].reverse().forEach((record) => {
      const row = document.createElement("tr");
      const values = [new Date(record.timestamp_utc).toLocaleString(), users[record.sender]?.name || record.sender,
        users[record.receiver]?.name || record.receiver, record.file_name, record.file_sha256];
      values.forEach((value, index) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        if (index === 4) cell.className = "hash";
        row.append(cell);
      });
      body.append(row);
    });
  } catch (error) { summary.textContent = error.message; summary.classList.remove("valid"); }
}

document.getElementById("validate-audit").addEventListener("click", async () => {
  const notice = document.getElementById("audit-notice");
  try {
    const { payload } = await api("/api/audit/validate", { method: "POST" });
    showNotice(notice, payload.detail, payload.valid ? "success" : "error");
    await loadAudit();
  } catch (error) { showNotice(notice, error.message, "error"); }
});

refreshStatus().catch((error) => {
  document.getElementById("identity-status").textContent = error.message;
});
