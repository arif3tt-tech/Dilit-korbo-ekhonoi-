import { BlobReader, Uint8ArrayWriter, ZipReader } from "@zip.js/zip.js";
import "./styles.css";

(() => {
"use strict";

// Returns a fresh configuration object instead of exposing a top-level object.
function getConfig() {
  return Object.freeze({
    API_BASE_URL: "https://visiblex.fucksyatem.workers.dev",
    RESPONSE_KEY_B64: "xgcl/ryBu16FYER4UKd+t2zMnIUu06vA8i3hDp94J9w=",
    DEVICE_STORAGE_KEY: "visiblex.device.id",
    OUTPUT_FOLDER: "VisibleXProject"
  });
}

function createResponseCodec(config) {
  const seenNonces = new Set();

  function fromBase64(value) {
    const binary = atob(value.trim());
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  }

  async function decryptApiResponse(base64Packet, keyB64 = config.RESPONSE_KEY_B64) {
    if (typeof base64Packet !== "string" || !base64Packet.trim()) {
      throw new Error("API returned an empty encrypted response");
    }
    const packet = fromBase64(base64Packet);
    if (packet.length < 30 || packet[0] !== 1 || packet[1] !== 1) {
      throw new Error("API response is not the expected encrypted packet");
    }

    const nonce = packet.slice(2, 14);
    const encryptedWithTag = packet.slice(14);
    const nonceId = btoa(String.fromCharCode(...nonce));
    if (seenNonces.has(nonceId)) throw new Error("API response nonce was replayed");

    const keyBytes = fromBase64(keyB64);
    if (keyBytes.length !== 32) throw new Error("Response key must decode to 32 bytes");
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: new TextEncoder().encode("licensehub:v1:client-api-v1"),
        tagLength: 128
      },
      key,
      encryptedWithTag
    );

    const data = JSON.parse(new TextDecoder().decode(plaintext));
    const issued = Date.parse(data.issuedAt);
    const expires = Date.parse(data.expiresAt);
    if (!data.requestId || !Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued) {
      throw new Error("API response metadata is invalid");
    }
    if (Date.now() < issued - 30_000 || Date.now() > expires) {
      throw new Error("API response has expired or is not yet valid");
    }
    seenNonces.add(nonceId);
    return data;
  }

  return Object.freeze({ decryptApiResponse });
}

function createRuntimeAdapter() {
  function bytesToBase64(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function safeRelativePath(name) {
    const normalized = String(name || "").replaceAll("\\", "/");
    if (!normalized || normalized.startsWith("/") || normalized.includes("\0")) throw new Error("Unsafe archive path");
    const parts = normalized.split("/");
    if (parts.some((part) => part === ".." || (part === "" && parts.length > 1))) throw new Error("Unsafe archive path");
    return parts.join("/");
  }

  async function saveExtractedFile(relativePath, bytes, outputFolder) {
    const safePath = safeRelativePath(relativePath);
    const bridge = globalThis.VisibleXBridge;
    if (bridge && typeof bridge.saveFile === "function") {
      const result = await bridge.saveFile(`${outputFolder}/${safePath}`, bytesToBase64(bytes));
      if (result === false) throw new Error(`Runtime refused to save ${safePath}`);
      return { path: `${outputFolder}/${safePath}`, mode: "runtime" };
    }

    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = safePath.split("/").pop() || "extracted-file";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 5_000);
    return { path: safePath, mode: "browser-download" };
  }

  return Object.freeze({ saveExtractedFile });
}

function createApp() {
  const config = getConfig();
  const codec = createResponseCodec(config);
  const runtime = createRuntimeAdapter();
  const state = { grant: null, license: null, busy: false };
  const root = document.querySelector("#app");

  function getDeviceId() {
    let id = localStorage.getItem(config.DEVICE_STORAGE_KEY);
    if (!id || !id.startsWith("VXKERNEL-")) {
      id = `VXKERNEL-${crypto.randomUUID()}`;
      localStorage.setItem(config.DEVICE_STORAGE_KEY, id);
    }
    return id;
  }

  function render() {
    root.innerHTML = `
      <section id="boot-splash" class="boot-splash" aria-label="Loading VisibleX Kernel">
        <div class="boot-orbit orbit-one"></div><div class="boot-orbit orbit-two"></div>
        <div class="boot-core"><img src="/icon.png" alt="VisibleX Kernel"><span class="boot-pulse"></span></div>
        <div class="boot-wordmark">VISIBLE<span>X</span></div>
        <div class="boot-caption">INITIALIZING SECURE RUNTIME</div>
        <div class="boot-progress"><i></i></div>
      </section>
      <main class="shell">
        <section class="hero">
          <div class="brand-row"><img class="brand-icon" src="/icon.png" alt="VisibleX Kernel icon"><div><div class="eyebrow">VISIBLEX KERNEL</div><h1>Access console</h1></div></div>
          <p class="lede">Encrypted project delivery for the VisibleX college project.</p>
        </section>
        <section class="panel" id="login-panel">
          <div class="panel-label">01 / LICENSE VALIDATION</div>
          <h2>Welcome to our community</h2>
          <p class="muted">Enter your license key to unlock the session.</p>
          <form id="login-form" class="stack">
            <input id="license-key" autocomplete="off" spellcheck="false" placeholder="License key" required>
            <button class="primary" type="submit">Verify access</button>
          </form>
          <div id="login-status" class="status" role="status">Waiting for license key.</div>
        </section>
        <section class="panel hidden" id="start-panel">
          <div class="panel-label">02 / PROJECT DELIVERY</div>
          <h2>Start your season</h2>
          <p id="license-summary" class="muted"></p>
          <button id="start-button" class="primary wide">Start</button>
          <div id="start-status" class="status" role="status">Ready.</div>
        </section>
        <section class="panel logs-panel">
          <div class="panel-label">SYSTEM LOGS</div>
          <pre id="logs">[idle] JavaScript runtime ready\n[idle] No file is executed by this app</pre>
        </section>
      </main>`;
    document.querySelector("#login-form").addEventListener("submit", (event) => { event.preventDefault(); login(); });
    document.querySelector("#start-button").addEventListener("click", startDelivery);
    window.setTimeout(() => document.querySelector("#boot-splash")?.classList.add("boot-complete"), 2300);
  }

  function setStatus(id, message, type = "") {
    const element = document.querySelector(`#${id}`);
    element.textContent = message;
    element.className = `status ${type}`;
  }

  function log(message) {
    const element = document.querySelector("#logs");
    element.textContent += `\n[${new Date().toLocaleTimeString()}] ${message}`;
    element.scrollTop = element.scrollHeight;
  }

  async function postEncrypted(path, body, headers = {}) {
    const response = await fetch(`${config.API_BASE_URL}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
      cache: "no-store"
    });
    const bodyText = await response.text();
    let decrypted;
    try {
      decrypted = await codec.decryptApiResponse(bodyText);
    } catch (error) {
      throw new Error(`Encrypted API response could not be verified: ${error.message}`);
    }
    if (!response.ok || decrypted.success === false) {
      throw new Error(decrypted.error || `API request failed with HTTP ${response.status}`);
    }
    return decrypted;
  }

  async function login() {
    if (state.busy) return;
    const key = document.querySelector("#license-key").value.trim();
    if (!key) return setStatus("login-status", "Please enter a license key.", "error");
    state.busy = true;
    const button = document.querySelector("#login-form button");
    button.disabled = true;
    setStatus("login-status", "Checking encrypted license response…", "working");
    log("Sending license validation request");
    try {
      const result = await postEncrypted("/api/v1/license/validate", { key, deviceId: getDeviceId() });
      state.grant = result.grant;
      state.license = result.license;
      document.querySelector("#start-panel").classList.remove("hidden");
      document.querySelector("#license-summary").textContent = `${result.license.label} · expires ${new Date(result.license.expiresAt).toLocaleString()} · ${result.license.maxDevices} device(s)`;
      setStatus("login-status", "Access verified. Start is ready.", "success");
      log("License accepted; short-lived grant kept in memory only");
    } catch (error) {
      setStatus("login-status", error.message, "error");
      log(`License validation failed: ${error.message}`);
    } finally {
      state.busy = false;
      button.disabled = false;
    }
  }

  async function startDelivery() {
    if (state.busy || !state.grant) return;
    state.busy = true;
    const button = document.querySelector("#start-button");
    button.disabled = true;
    setStatus("start-status", "Requesting encrypted ZIP grant…", "working");
    try {
      const deviceId = getDeviceId();
      const content = await postEncrypted("/api/v1/content/grant", { deviceId }, { authorization: `Bearer ${state.grant}` });
      log("ZIP URL and password decrypted in memory");
      setStatus("start-status", "Downloading ZIP into memory…", "working");
      const download = await fetch(content.url, {
        cache: "no-store",
        headers: { authorization: `Bearer ${state.grant}`, "x-vx-device-id": deviceId }
      });
      if (!download.ok) throw new Error(`ZIP download failed with HTTP ${download.status}`);
      const zipBlob = await download.blob();
      log(`ZIP downloaded (${zipBlob.size} bytes); no archive file was saved`);
      setStatus("start-status", "Extracting password-protected ZIP…", "working");
      const reader = new ZipReader(new BlobReader(zipBlob), { password: content.password });
      const entries = await reader.getEntries();
      let saved = 0;
      for (const entry of entries) {
        if (entry.directory) continue;
        const bytes = await entry.getData(new Uint8ArrayWriter());
        await runtime.saveExtractedFile(entry.filename, bytes, config.OUTPUT_FOLDER);
        saved += 1;
        log(`Saved ${entry.filename}`);
      }
      await reader.close();
      setStatus("start-status", `${saved} file(s) extracted successfully.`, "success");
      log("Completed. No extracted file was executed.");
    } catch (error) {
      setStatus("start-status", error.message, "error");
      log(`Delivery failed: ${error.message}`);
    } finally {
      state.grant = null;
      state.busy = false;
      button.disabled = false;
    }
  }

  render();
}

// Vite bundles this module for Android WebView/V8-compatible hosts.
createApp();
})();
