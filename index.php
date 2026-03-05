<?php
/**
 * Cool PSK Chat v4 (single file) — GROUP CHATS
 *
 * HTTP UI:
 *   - Place this file on a PHP web server and open it in a browser.
 *
 * WebSocket relay daemon:
 *   php cool_psk_chat_v4.php ws 0.0.0.0 8081
 *
 * Group security model (practical + still single-file):
 *   - Password is ONLY used to authenticate/bootstrap peers and protect the initial key exchange on the wire.
 *   - Each client generates an ephemeral ECDH keypair (P-256) and broadcasts a password-encrypted "hello" containing its pubkey.
 *   - For every peer pair, clients derive a pairwise secret (ECDH) authenticated by the password-protected hello channel.
 *   - Each sender uses a Sender Key chain (one per sender) for efficient group messaging:
 *       * Sender chain key is distributed to each peer using the pairwise secret (sender-key distribution message).
 *       * Each group message uses a per-message derived key (ratchet) from that sender's chain.
 *   - New members can decrypt messages only after receiving sender keys (no access to history before joining).
 *
 * What you get:
 *   ✅ Multi-person rooms
 *   ✅ Forward secrecy per sender (sender-key ratchet) + per-peer pairwise secrets for distribution
 *   ✅ Anti-replay (packet-hash LRU + per-sender seq LRU)
 *   ✅ Fixed-size encrypted frames (length obfuscation)
 *   ✅ WebSocket push + PoW + rate limits + per-IP connection limits
 *   ✅ Optional traffic padding (dummy encrypted frames)
 *   ✅ PSK audio fun (DBPSK 300/600/1200 + optional Hamming FEC) stays unchanged
 *
 * Limitations (honest + fixable):
 *   - Membership changes (kick/leave) don’t automatically guarantee "future secrecy" unless senders rotate sender keys.
 *     v4 includes a "Rotate Sender Key" button; use it after removing someone or suspecting compromise.
 */

declare(strict_types=1);

const STORAGE_DIR = __DIR__ . '/chat_rooms_v4';
const MAX_LOG_LINES = 12000;
const MAX_FRAME_B64 = 4096;
const MAX_ROOM_HEX_LEN = 64;
const MIN_ROOM_HEX_LEN = 16;

const MAX_TOTAL_CLIENTS = 1500;
const MAX_CONNS_PER_IP = 35;

if (PHP_SAPI === 'cli' && isset($argv[1])) {
  if ($argv[1] === 'ws') {
    $host = $argv[2] ?? '0.0.0.0';
    $port = (int)($argv[3] ?? 8081);
    run_websocket_server($host, $port);
    exit;
  }
  // Convenience: `php file.php 8081` runs WS relay on 0.0.0.0:8081
  if (ctype_digit((string)$argv[1])) {
    $port = (int)$argv[1];
    run_websocket_server('0.0.0.0', $port);
    exit;
  }
}

if (!is_dir(STORAGE_DIR)) @mkdir(STORAGE_DIR, 0700, true);

$action = $_GET['action'] ?? '';
if ($action === 'health') {
  header('Content-Type: application/json');
  echo json_encode(['ok' => true, 'time' => gmdate('c')]);
  exit;
}

header('Content-Type: text/html; charset=utf-8');
echo render_page();

function render_page(): string {
  $self = htmlspecialchars(basename(__FILE__), ENT_QUOTES);
  $html = <<<'HTML'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Cool PSK Chat v4 (Groups)</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; background:#0b0f14; color:#e8eef6; }
  .wrap { max-width: 1060px; margin: 0 auto; padding: 14px; }
  .card { background:#121a24; border:1px solid #1e2a3a; border-radius: 14px; padding: 14px; box-shadow: 0 8px 30px rgba(0,0,0,.25); }
  h1 { font-size: 18px; margin: 0 0 10px; }
  label { display:block; font-size: 12px; opacity: .9; margin: 10px 0 6px; }
  input, button, select, textarea { width:100%; box-sizing:border-box; border-radius: 12px; border: 1px solid #243246; background:#0e1520; color:#e8eef6; padding: 10px 12px; font-size: 14px; }
  textarea { min-height: 94px; resize: vertical; }
  .row { display:flex; gap: 10px; flex-wrap: wrap; }
  .row > * { flex:1; min-width: 160px; }
  .btn { cursor:pointer; border: 1px solid #2b3b53; background:#152133; }
  .btn:disabled { opacity: .45; cursor: not-allowed; }
  .pill { display:inline-flex; gap:8px; align-items:center; padding: 6px 10px; border:1px solid #243246; border-radius: 999px; font-size: 12px; opacity:.95; }
  .statusDot { width:10px; height:10px; border-radius:999px; background:#6b7280; display:inline-block; }
  .dotGood { background:#22c55e; }
  .dotWarn { background:#f59e0b; }
  .dotBad  { background:#ef4444; }
  .chat { margin-top: 12px; height: 44vh; min-height: 340px; overflow:auto; padding: 10px; background:#0e1520; border: 1px solid #243246; border-radius: 14px; }
  .msg { margin: 10px 0; padding: 10px 12px; border-radius: 14px; border:1px solid #243246; background:#0b121c; }
  .meta { font-size: 11px; opacity:.75; display:flex; justify-content: space-between; gap: 10px; }
  .txt { white-space: pre-wrap; word-wrap: break-word; margin-top: 6px; }
  .mine { border-color:#2a5b4a; background:#0c1914; }
  .sys { border-style: dashed; opacity: .9; }
  .small { font-size: 12px; opacity:.85; }
  .grid2 { display:grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .kbd { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; padding: 2px 6px; border:1px solid #243246; border-radius: 8px; background:#0e1520; }
  .footer { margin-top: 10px; opacity:.7; font-size: 12px; line-height: 1.35; }
  details { margin-top: 10px; }
  summary { cursor:pointer; }
  a { color:#9bd1ff; }
  .bar { height: 8px; border-radius: 999px; border:1px solid #243246; background:#0e1520; overflow:hidden; }
  .bar > div { height:100%; width: 5%; background:#6b7280; transition: width .25s ease; }
  .peers { margin-top:10px; display:flex; gap:8px; flex-wrap:wrap; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div style="display:flex; justify-content: space-between; gap:10px; align-items:center;">
      <h1>Cool PSK Chat v4 (Groups)</h1>
      <div class="pill">
        <span id="dot" class="statusDot"></span>
        <span id="status">disconnected</span>
      </div>
    </div>

    <div class="grid2">
      <div>
        <label>Shared room password (never sent to server)</label>
        <div class="row">
          <input id="pw" type="password" placeholder="Use a strong passphrase" autocomplete="new-password" />
          <button id="btnGen" class="btn" style="max-width:170px;">Generate</button>
        </div>
        <div class="bar" title="Password strength"><div id="pwBar"></div></div>
        <div class="footer">v4 uses password only to authenticate bootstrap; group messages use per-sender ratcheting keys (Sender Keys).</div>
      </div>
      <div>
        <label>Nickname (encrypted)</label>
        <input id="nick" type="text" placeholder="Ben" maxlength="32" />
        <div class="row" style="margin-top:10px;">
          <button id="btnCopyInvite" class="btn">Copy invite text</button>
          <button id="btnShare" class="btn">Share…</button>
          <button id="btnRotate" class="btn">Rotate Sender Key</button>
        </div>
        <div class="footer">Rotate after removing someone / compromise. New sender key is distributed to current peers.</div>
      </div>
    </div>

    <div class="row" style="margin-top:10px;">
      <button id="btnConnect" class="btn">Connect</button>
      <button id="btnDisconnect" class="btn" disabled>Disconnect</button>
    </div>

    <div class="row" style="margin-top:10px;">
      <div class="pill"><input id="mute" type="checkbox" style="width:auto; margin:0;" /> <label for="mute" style="display:inline; margin:0;">Mute PSK sound</label></div>
      <div class="pill"><input id="pskOn" type="checkbox" style="width:auto; margin:0;" checked /> <label for="pskOn" style="display:inline; margin:0;">Play PSK on send/recv</label></div>
      <div class="pill">
        <span class="small">Bitrate</span>
        <select id="bitrate" style="width:auto; padding:6px 10px;">
          <option value="300">300 b/s</option>
          <option value="600">600 b/s</option>
          <option value="1200" selected>1200 b/s</option>
        </select>
      </div>
      <div class="pill"><input id="fec" type="checkbox" style="width:auto; margin:0;" checked /> <label for="fec" style="display:inline; margin:0;">FEC (Hamming)</label></div>
      <div class="pill"><input id="padTraffic" type="checkbox" style="width:auto; margin:0;" /> <label for="padTraffic" style="display:inline; margin:0;">Traffic padding</label></div>
    </div>

    <div class="peers" id="peers"></div>
    <div class="chat" id="chat"></div>

    <label>Message</label>
    <div class="row">
      <input id="msg" type="text" placeholder="Type a message..." maxlength="600" />
      <button id="btnSend" class="btn" disabled style="max-width:160px;">Send</button>
    </div>

    <details>
      <summary>PSK tools (export WAV / decode WAV)</summary>
      <div style="margin-top:10px;" class="grid2">
        <div>
          <label>Export last packet as WAV</label>
          <button id="btnExportWav" class="btn" disabled>Download WAV</button>
        </div>
        <div>
          <label>Decode a WAV back into text (generated by this app)</label>
          <input id="wavIn" type="file" accept="audio/wav" />
          <button id="btnDecodeWav" class="btn" disabled>Decode WAV</button>
        </div>
      </div>
    </details>

    <details>
      <summary>Server / deployment notes</summary>
      <div class="footer">
        <div>HTTP page: <span class="kbd">{{SELF}}</span></div>
        <div>WebSocket daemon: <span class="kbd">php {{SELF}} ws 0.0.0.0 8081</span></div>
      </div>
    </details>
  </div>
</div>

<script>
(() => {
  // -----------------------------
  // Config
  // -----------------------------
  const WS_DEFAULT_PORT = 8081;
  const FRAME_PLAINTEXT_LEN = 640;
  const WS_MAX_B64 = 4096;

  const PBKDF2_ITERS = 200000;
  const PBKDF2_HASH = "SHA-256";

  const AES_ALGO = "AES-GCM";
  const NONCE_LEN = 12;
  const TAG_LEN = 16;

  const FRESH_MS = 10 * 60 * 1000;

  // Sender-key ratchet
  const MAX_SKIP = 96;

  // DBPSK audio
  const AUDIO_SR = 48000;
  const CARRIER_HZ = 3000;
  const PREAMBLE_BITS = 128;
  const SYNC_WORD = 0xDDAA55EE;

  // PoW
  let powChallenge = null;
  let powBits = 16;

  // -----------------------------
  // UI
  // -----------------------------
  const el = (id) => document.getElementById(id);
  const chat = el("chat");
  const dot = el("dot");
  const status = el("status");
  const peersEl = el("peers");

  const btnConnect = el("btnConnect");
  const btnDisconnect = el("btnDisconnect");
  const btnSend = el("btnSend");
  const btnExportWav = el("btnExportWav");
  const btnDecodeWav = el("btnDecodeWav");
  const btnGen = el("btnGen");
  const btnCopyInvite = el("btnCopyInvite");
  const btnShare = el("btnShare");
  const btnRotate = el("btnRotate");
  const pwBar = el("pwBar");

  const pwEl = el("pw");
  const nickEl = el("nick");
  const msgEl = el("msg");
  const muteEl = el("mute");
  const pskOnEl = el("pskOn");
  const bitrateEl = el("bitrate");
  const fecEl = el("fec");
  const wavInEl = el("wavIn");
  const padTrafficEl = el("padTraffic");

  function setStatus(text, cls) {
    status.textContent = text;
    dot.className = "statusDot " + (cls || "");
  }

  function addMsg({who, text, ts, mine=false, sys=false}) {
    const div = document.createElement("div");
    div.className = "msg" + (mine ? " mine" : "") + (sys ? " sys" : "");
    const meta = document.createElement("div");
    meta.className = "meta";
    const left = document.createElement("div");
    left.textContent = who;
    const right = document.createElement("div");
    right.textContent = new Date(ts || Date.now()).toLocaleString();
    meta.appendChild(left); meta.appendChild(right);
    const body = document.createElement("div");
    body.className = "txt";
    body.textContent = text;
    div.appendChild(meta);
    div.appendChild(body);
    chat.appendChild(div);
    chat.scrollTop = chat.scrollHeight;
  }


  // --- WebCrypto / secure context check ---
  // This app requires WebCrypto (crypto.subtle) for AES-GCM, HKDF, SHA-256.
  // Most browsers only expose crypto.subtle on HTTPS (or http://localhost).
  if (!window.crypto || !window.crypto.subtle || typeof window.crypto.subtle.digest !== "function") {
    setStatus("WebCrypto unavailable", "dotBad");
    addMsg({
      who: "system",
      sys: true,
      text:
        "WebCrypto (crypto.subtle) is not available in this browser/context.\n\n" +
        "Fix: open this site over HTTPS (recommended) or use http://localhost.\n" +
        "On LAN/IP (10.x.x.x) over plain HTTP, many browsers disable crypto.subtle.\n\n" +
        "After enabling HTTPS, reload and try again."
    });
    btnConnect.disabled = true;
  }
  function renderPeers() {
    peersEl.innerHTML = "";
    const pill = (txt) => {
      const d = document.createElement("div");
      d.className = "pill";
      d.textContent = txt;
      peersEl.appendChild(d);
    };
    pill("you: " + clientId);
    const ids = Object.keys(peers).sort();
    for (const sid of ids) {
      const p = peers[sid];
      const ok = (p.pairwiseReady ? "pair✓" : "pair…") + " / " + (p.senderReady ? "sk✓" : "sk…");
      pill(sid + " (" + ok + ")");
    }
  }

  // -----------------------------
  // Helpers
  // -----------------------------
  const te = new TextEncoder();
  const td = new TextDecoder();

  function hexOf(buf) {
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2,"0")).join("");
  }

  function bytesToB64(bytes) {
    let bin = "";
    for (let i=0;i<bytes.length;i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i=0;i<bin.length;i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function sha256(bytes) {
    const buf = await crypto.subtle.digest("SHA-256", bytes);
    return new Uint8Array(buf);
  }

  function concatBytes(...arrs) {
    const n = arrs.reduce((a,b)=>a+b.length,0);
    const out = new Uint8Array(n);
    let o=0;
    for (const a of arrs) { out.set(a,o); o += a.length; }
    return out;
  }

  async function kdf2(tagByte, keyBytes) {
    const t = new Uint8Array([tagByte]);
    const h = await sha256(concatBytes(t, keyBytes));
    return h;
  }

  async function hkdf(rawSecret, saltBytes, infoStr, len=32) {
    try {
      const ikm = await crypto.subtle.importKey("raw", rawSecret, "HKDF", false, ["deriveBits"]);
      const bits = await crypto.subtle.deriveBits({name:"HKDF", hash:"SHA-256", salt: saltBytes, info: te.encode(infoStr)}, ikm, len*8);
      return new Uint8Array(bits);
    } catch {
      let out = new Uint8Array(0);
      let ctr = 1;
      while (out.length < len) {
        const h = await sha256(concatBytes(saltBytes, te.encode(infoStr), rawSecret, new Uint8Array([ctr])));
        out = concatBytes(out, h);
        ctr++;
      }
      return out.slice(0,len);
    }
  }

  // -----------------------------
  // Password tools
  // -----------------------------
  function genPassphrase() {
    const words = ["drift","reef","signal","hammer","orbit","carbon","sydney","weld","kingfish","shell","marina","cipher",
      "sunset","radar","matrix","vortex","polaris","bunker","atlas","ember","rivet","neon","delta","plasma","lunar",
      "aurora","harbour","vector","magnet","anchor","tiger","falcon","monsoon","pixel","cobalt","rocket","glacier",
      "stride","canyon","opal","zenith","nitro","crypt","harpoon","octane","wombat","eclipse"];
    const pick = () => words[(crypto.getRandomValues(new Uint32Array(1))[0] % words.length)];
    return `${pick()}-${pick()}-${pick()}-${pick()}-${pick()}`;
  }

  function scorePassword(pw) {
    if (!pw) return 0;
    let s = 0;
    if (pw.length >= 10) s += 15;
    if (pw.length >= 16) s += 20;
    if (pw.length >= 24) s += 20;
    if (/[A-Z]/.test(pw)) s += 10;
    if (/[a-z]/.test(pw)) s += 10;
    if (/[0-9]/.test(pw)) s += 10;
    if (/[^A-Za-z0-9]/.test(pw)) s += 15;
    if (/password|1234|qwer|letmein|admin/i.test(pw)) s -= 30;
    return Math.max(0, Math.min(100, s));
  }

  function updatePwMeter() {
    const s = scorePassword(pwEl.value);
    pwBar.style.width = `${Math.max(5,s)}%`;
    pwBar.style.background = s >= 80 ? "#22c55e" : (s >= 50 ? "#f59e0b" : "#ef4444");
  }

  pwEl.addEventListener("input", updatePwMeter);
  btnGen.addEventListener("click", () => { pwEl.value = genPassphrase(); updatePwMeter(); });

  btnCopyInvite.addEventListener("click", async () => {
    const pw = pwEl.value || "";
    const url = location.href.split("#")[0];
    const txt = `Cool PSK Chat v4 (Groups)\nURL: ${url}\nPassword: ${pw}\n(Share carefully)`;
    try { await navigator.clipboard.writeText(txt); addMsg({who:"system", text:"Invite copied.", sys:true}); }
    catch { addMsg({who:"system", text:"Clipboard blocked. Copy manually.", sys:true}); }
  });

  btnShare.addEventListener("click", async () => {
    const pw = pwEl.value || "";
    const url = location.href.split("#")[0];
    const txt = `Cool PSK Chat v4 (Groups)\n${url}\nPassword: ${pw}`;
    if (navigator.share) { try { await navigator.share({ title:"Cool PSK Chat v4", text: txt }); } catch {} }
    else addMsg({who:"system", text:"Share API not available. Use Copy invite.", sys:true});
  });

  // -----------------------------
  // Fixed-size frame pack/unpack + AES-GCM with raw key bytes
  // -----------------------------
  function packPlain(obj) {
    const json = te.encode(JSON.stringify(obj));
    if (json.length > FRAME_PLAINTEXT_LEN - 2) throw new Error("message too large");
    const out = new Uint8Array(FRAME_PLAINTEXT_LEN);
    out[0] = (json.length >>> 8) & 0xff;
    out[1] = json.length & 0xff;
    out.set(json, 2);
    crypto.getRandomValues(out.subarray(2 + json.length));
    return out;
  }

  function unpackPlain(plainBytes) {
    const len = (plainBytes[0] << 8) | plainBytes[1];
    if (len < 2 || len > plainBytes.length - 2) throw new Error("bad length");
    const jsonBytes = plainBytes.subarray(2, 2 + len);
    return JSON.parse(td.decode(jsonBytes));
  }

  async function importAesKey(raw32) {
    return crypto.subtle.importKey("raw", raw32, {name:AES_ALGO, length:256}, false, ["encrypt","decrypt"]);
  }

  async function encryptWithKey(rawKey32, plainBytes, aadBytes) {
    const key = await importAesKey(rawKey32);
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
    const ct = await crypto.subtle.encrypt({ name: AES_ALGO, iv: nonce, additionalData: aadBytes || new Uint8Array() }, key, plainBytes);
    const ctBytes = new Uint8Array(ct);
    const out = new Uint8Array(nonce.length + ctBytes.length);
    out.set(nonce, 0); out.set(ctBytes, nonce.length);
    return out;
  }

  async function decryptWithKey(rawKey32, packetBytes, aadBytes) {
    if (packetBytes.length < NONCE_LEN + TAG_LEN + 8) throw new Error("packet too small");
    const key = await importAesKey(rawKey32);
    const nonce = packetBytes.subarray(0, NONCE_LEN);
    const ct = packetBytes.subarray(NONCE_LEN);
    const plain = await crypto.subtle.decrypt({ name: AES_ALGO, iv: nonce, additionalData: aadBytes || new Uint8Array() }, key, ct);
    return new Uint8Array(plain);
  }

  // -----------------------------
  // Room & password-derived bootstrap key
  // -----------------------------
  async function deriveRoomId(password) {
    const h = await sha256(te.encode("room:" + password));
    return hexOf(h).slice(0, 32);
  }

  async function derivePasswordKeyBytes(password, roomIdHex) {
    const salt = te.encode("salt:" + roomIdHex);
    const baseKey = await crypto.subtle.importKey("raw", te.encode(password), {name:"PBKDF2"}, false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({name:"PBKDF2", salt, iterations: PBKDF2_ITERS, hash: PBKDF2_HASH}, baseKey, 256);
    return new Uint8Array(bits);
  }

  // -----------------------------
  // PoW
  // -----------------------------
  function leadingZeroBits(u8) {
    let n = 0;
    for (const b of u8) {
      if (b === 0) { n += 8; continue; }
      for (let i=7;i>=0;i--) { if ((b & (1<<i)) === 0) n++; else return n; }
    }
    return n;
  }

  async function computePowNonce(challengeHex, payloadB64, bits) {
    const chBytes = te.encode(challengeHex);
    const payBytes = te.encode(payloadB64);
    const buf = new Uint8Array(chBytes.length + payBytes.length + 4);
    buf.set(chBytes, 0);
    buf.set(payBytes, chBytes.length);

    for (let attempt = 0; attempt < 6_000_000; attempt++) {
      const nonce = (Math.random() * 0xFFFFFFFF) >>> 0;
      buf[buf.length-4] = (nonce >>> 24) & 0xff;
      buf[buf.length-3] = (nonce >>> 16) & 0xff;
      buf[buf.length-2] = (nonce >>> 8) & 0xff;
      buf[buf.length-1] = nonce & 0xff;
      const h = await sha256(buf);
      if (leadingZeroBits(h) >= bits) return nonce.toString(10);
      if ((attempt & 8191) === 0) await new Promise(r => setTimeout(r, 0));
    }
    throw new Error("PoW failed");
  }

  // -----------------------------
  // DBPSK audio (same as v2/v3)
  // -----------------------------
  function u32ToBytesBE(x) { return new Uint8Array([(x>>>24)&255,(x>>>16)&255,(x>>>8)&255,x&255]); }

  function crc32(bytes) {
    let crc = 0xFFFFFFFF;
    for (let i=0;i<bytes.length;i++) {
      crc ^= bytes[i];
      for (let k=0;k<8;k++) {
        const m = -(crc & 1);
        crc = (crc >>> 1) ^ (0xEDB88320 & m);
      }
    }
    return (~crc) >>> 0;
  }

  function ham84EncodeNibble(n) {
    const d1 = (n>>0)&1, d2=(n>>1)&1, d3=(n>>2)&1, d4=(n>>3)&1;
    const p1 = d1 ^ d2 ^ d4;
    const p2 = d1 ^ d3 ^ d4;
    const p3 = d2 ^ d3 ^ d4;
    const p0 = p1 ^ p2 ^ d1 ^ p3 ^ d2 ^ d3 ^ d4;
    return (p1<<7)|(p2<<6)|(d1<<5)|(p3<<4)|(d2<<3)|(d3<<2)|(d4<<1)|(p0<<0);
  }

  function ham84DecodeByte(b) {
    const p1=(b>>7)&1, p2=(b>>6)&1, d1=(b>>5)&1, p3=(b>>4)&1, d2=(b>>3)&1, d3=(b>>2)&1, d4=(b>>1)&1;
    const s1 = p1 ^ d1 ^ d2 ^ d4;
    const s2 = p2 ^ d1 ^ d3 ^ d4;
    const s3 = p3 ^ d2 ^ d3 ^ d4;
    const syn = (s3<<2)|(s2<<1)|s1;
    let bb = b;
    if (syn !== 0) {
      const bitIndex = [null,7,6,5,4,3,2,1][syn];
      bb ^= (1<<bitIndex);
    }
    const bits = [ (bb>>7)&1,(bb>>6)&1,(bb>>5)&1,(bb>>4)&1,(bb>>3)&1,(bb>>2)&1,(bb>>1)&1,(bb>>0)&1 ];
    const okParity = (bits.reduce((a,v)=>a^v,0) === 0);
    const dd1=(bb>>5)&1, dd2=(bb>>3)&1, dd3=(bb>>2)&1, dd4=(bb>>1)&1;
    const nibble = (dd4<<3)|(dd3<<2)|(dd2<<1)|(dd1<<0);
    return { nibble, okParity };
  }

  function fecEncode(bytes) {
    const out = new Uint8Array(bytes.length*2);
    for (let i=0;i<bytes.length;i++) {
      out[i*2]   = ham84EncodeNibble(bytes[i] & 0x0F);
      out[i*2+1] = ham84EncodeNibble((bytes[i] >>> 4) & 0x0F);
    }
    return out;
  }

  function fecDecode(bytes) {
    if (bytes.length % 2) throw new Error("bad fec length");
    const out = new Uint8Array(bytes.length/2);
    let bad = 0;
    for (let i=0;i<out.length;i++) {
      const a = ham84DecodeByte(bytes[i*2]);
      const b = ham84DecodeByte(bytes[i*2+1]);
      if (!a.okParity) bad++;
      if (!b.okParity) bad++;
      out[i] = (b.nibble<<4) | a.nibble;
    }
    return { out, bad };
  }

  function bytesToBits(bytes) {
    const bits = new Uint8Array(bytes.length*8);
    let k=0;
    for (const b of bytes) for (let i=7;i>=0;i--) bits[k++] = (b>>i)&1;
    return bits;
  }

  function bitsToBytes(bits) {
    const n = Math.floor(bits.length/8);
    const out = new Uint8Array(n);
    for (let i=0;i<n;i++) {
      let b=0;
      for (let j=0;j<8;j++) b = (b<<1) | (bits[i*8+j]&1);
      out[i]=b;
    }
    return out;
  }

  function makeDbpskWavFromPacket(packetBytes, bitrate, useFec) {
    let data = packetBytes;
    if (useFec) data = fecEncode(packetBytes);

    const hdr = new Uint8Array(6);
    hdr.set(u32ToBytesBE(SYNC_WORD), 0);
    hdr[4] = (data.length>>>8)&255; hdr[5] = data.length&255;

    const crcB = u32ToBytesBE(crc32(data));
    const payload = new Uint8Array(hdr.length + data.length + crcB.length);
    payload.set(hdr,0); payload.set(data,hdr.length); payload.set(crcB,hdr.length+data.length);

    const pre = new Uint8Array(PREAMBLE_BITS);
    for (let i=0;i<pre.length;i++) pre[i] = i&1;

    const bitsPayload = bytesToBits(payload);
    const bits = new Uint8Array(pre.length + bitsPayload.length);
    bits.set(pre,0); bits.set(bitsPayload, pre.length);

    const spb = Math.floor(AUDIO_SR / bitrate);
    const totalSamples = bits.length * spb;
    const pcm = new Float32Array(totalSamples);

    let phase = 0;
    const w = 2*Math.PI*CARRIER_HZ/AUDIO_SR;
    let idx=0;
    for (let bi=0; bi<bits.length; bi++) {
      if (bits[bi] === 1) phase += Math.PI;
      for (let s=0; s<spb; s++) {
        const t = idx + s;
        const env = Math.sin(Math.PI * (s/(spb-1)));
        pcm[t] = 0.55 * env * Math.sin(w * t + phase);
      }
      idx += spb;
    }
    return floatToWavBlob(pcm, AUDIO_SR);
  }

  function floatToWavBlob(floatSamples, sampleRate) {
    const n = floatSamples.length;
    const bytesPerSample = 2;
    const dataSize = n * bytesPerSample;
    const buf = new ArrayBuffer(44 + dataSize);
    const view = new DataView(buf);
    const writeStr = (off, s) => { for (let i=0;i<s.length;i++) view.setUint8(off+i, s.charCodeAt(i)); };

    writeStr(0, "RIFF");
    view.setUint32(4, 36 + dataSize, true);
    writeStr(8, "WAVE");
    writeStr(12, "fmt ");
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true);
    view.setUint16(22, 1, true);
    view.setUint32(24, sampleRate, true);
    view.setUint32(28, sampleRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeStr(36, "data");
    view.setUint32(40, dataSize, true);

    let o=44;
    for (let i=0;i<n;i++) {
      let s = Math.max(-1, Math.min(1, floatSamples[i]));
      view.setInt16(o, (s<0 ? s*0x8000 : s*0x7FFF) | 0, true);
      o += 2;
    }
    return new Blob([buf], { type: "audio/wav" });
  }

  async function playWavBlob(blob) {
    const url = URL.createObjectURL(blob);
    try {
      const a = new Audio(url);
      a.volume = 0.9;
      await a.play();
      a.onended = () => URL.revokeObjectURL(url);
    } catch {
      URL.revokeObjectURL(url);
    }
  }

  async function decodeDbpskWavToPacket(file, bitrate, useFec) {
    const ab = await file.arrayBuffer();
    const view = new DataView(ab);
    const riff = String.fromCharCode(...new Uint8Array(ab.slice(0,4)));
    if (riff !== "RIFF") throw new Error("not WAV");
    const fmtOff = findChunk(ab, "fmt ");
    const dataOff = findChunk(ab, "data");
    if (fmtOff < 0 || dataOff < 0) throw new Error("bad WAV");
    const audioFmt = view.getUint16(fmtOff+8, true);
    const channels = view.getUint16(fmtOff+10, true);
    const sr = view.getUint32(fmtOff+12, true);
    const bits = view.getUint16(fmtOff+22, true);
    if (audioFmt !== 1 || channels !== 1 || bits !== 16) throw new Error("WAV must be PCM 16-bit mono");
    if (sr !== AUDIO_SR) throw new Error("WAV sample rate mismatch");

    const dataSize = view.getUint32(dataOff+4, true);
    const dataStart = dataOff + 8;
    const n = dataSize / 2;
    const pcm = new Float32Array(n);
    for (let i=0;i<n;i++) pcm[i] = view.getInt16(dataStart + i*2, true) / 32768.0;

    const spb = Math.floor(AUDIO_SR / bitrate);
    const w = 2*Math.PI*CARRIER_HZ/AUDIO_SR;
    const bitsOut = [];
    let prevSign = 1;

    const symCount = Math.floor(pcm.length / spb);
    for (let si=0; si<symCount; si++) {
      const i0 = si*spb;
      let I=0;
      for (let s=0; s<spb; s++) {
        const t = i0 + s;
        const env = Math.sin(Math.PI * (s/(spb-1)));
        I += (pcm[t]*env) * Math.cos(w*t);
      }
      const sign = (I >= 0) ? 1 : -1;
      bitsOut.push(sign === prevSign ? 0 : 1);
      prevSign = sign;
    }

    const pre = [];
    for (let i=0;i<PREAMBLE_BITS;i++) pre.push(i&1);
    const syncBits = bytesToBits(u32ToBytesBE(SYNC_WORD));
    const target = pre.concat([...syncBits]);
    const idx = findBitPattern(bitsOut, target, 8);
    if (idx < 0) throw new Error("sync not found");

    let pos = idx + target.length;
    const lenBits = bitsOut.slice(pos, pos+16); pos += 16;
    const lenBytes = bitsToBytes(new Uint8Array(lenBits.concat(new Array(8 - (lenBits.length%8||8)).fill(0))).slice(0,16));
    const dataLen = (lenBytes[0]<<8) | lenBytes[1];
    const dataBits = bitsOut.slice(pos, pos + dataLen*8); pos += dataLen*8;
    const crcBits = bitsOut.slice(pos, pos + 32);
    const data = bitsToBytes(new Uint8Array(dataBits));
    const crcBytes = bitsToBytes(new Uint8Array(crcBits.concat(new Array(8 - (crcBits.length%8||8)).fill(0))).slice(0,32));
    const crc = (crcBytes[0]<<24)|(crcBytes[1]<<16)|(crcBytes[2]<<8)|crcBytes[3];
    if ((crc32(data)>>>0) !== (crc>>>0)) throw new Error("CRC mismatch");

    let packet = data;
    if (useFec) packet = fecDecode(data).out;
    return packet;
  }

  function findChunk(ab, fourcc) {
    const u8 = new Uint8Array(ab);
    for (let i=12; i+8 <= u8.length; ) {
      const id = String.fromCharCode(u8[i],u8[i+1],u8[i+2],u8[i+3]);
      const size = new DataView(ab).getUint32(i+4, true);
      if (id === fourcc) return i;
      i += 8 + size;
    }
    return -1;
  }

  function findBitPattern(bits, pattern, maxHamming) {
    for (let i=0; i + pattern.length <= bits.length; i++) {
      let d=0;
      for (let j=0;j<pattern.length;j++) d += (bits[i+j]===pattern[j] ? 0 : 1);
      if (d <= maxHamming) return i;
    }
    return -1;
  }

  // -----------------------------
  // Networking
  // -----------------------------
  let ws = null;
  let connected = false;

  // Session state
  let password = null;
  let roomId = null;
  let pwdKeyBytes = null;

  let clientId = null;
  let appSeq = 0;

  // Group state
  // peers[sid] = { sid, pubKey, pairwiseReady, pairKeyBytes, senderReady, sender:{ck,n,skipped:Map}, nickHint }
  const peers = {};

  // My sender key
  let mySender = null; // {skid, ck, n}

  // Replay protection
  const seenPkt = new Map(); // hash -> ts
  function rememberPkt(h) {
    seenPkt.set(h, Date.now());
    if (seenPkt.size > 512) {
      const first = seenPkt.keys().next().value;
      seenPkt.delete(first);
    }
  }

  let lastPacketForAudio = null;
  let padTimer = null;
  let lastRealSend = 0;

  // Ephemeral ECDH for pairwise derivations
  let ecdhKeyPair = null;
  let myPubRawB64 = null;

  function wsUrlGuess() {
    const url = new URL(location.href);
    const qp = url.searchParams.get("ws");
    if (qp) return qp;
    // Apache-friendly default: same-origin /ws, proxied to the local relay.
    const wsScheme = (location.protocol === "https:") ? "wss://" : "ws://";
    return wsScheme + location.host + "/ws";
  }

  async function connect() {
    password = pwEl.value || "";
    const nick = (nickEl.value || "anon").slice(0,32);
    if (password.length < 10) {
      addMsg({who:"system", text:"Use a longer passphrase (10+ chars).", sys:true});
      return;
    }

    roomId = await deriveRoomId(password);
    pwdKeyBytes = await derivePasswordKeyBytes(password, roomId);

    clientId = hexOf(await sha256(te.encode("client:" + roomId + ":" + Math.random() + ":" + Date.now()))).slice(0, 16);
    appSeq = 0;

    // ECDH
    ecdhKeyPair = await crypto.subtle.generateKey({name:"ECDH", namedCurve:"P-256"}, true, ["deriveBits"]);
    const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ecdhKeyPair.publicKey));
    myPubRawB64 = bytesToB64(pubRaw);

    // reset group state
    for (const k of Object.keys(peers)) delete peers[k];
    mySender = null;

    addMsg({who:"system", text:`Room ${roomId}. Connecting…`, sys:true});
    setStatus("connecting…", "dotWarn");
    renderPeers();

    await tryWebSocketConnect(nick);

    // Create initial sender key + broadcast hello
    await rotateSenderKey(true);
    await sendHello(nick);

    // Re-broadcast hello occasionally so late joiners can establish pairwise keys.
    setInterval(() => { try { sendHello(nick); } catch {} }, 30000);

    // start keepalive
    setInterval(() => {
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({type:"ping", t:Date.now()}));
    }, 15000);
  }

  function disconnect() {
    if (padTimer) { clearInterval(padTimer); padTimer = null; }
    if (ws) { try { ws.close(); } catch {} }
    ws = null;
    connected = false;
    btnSend.disabled = true;
    btnDisconnect.disabled = true;
    btnConnect.disabled = false;
    btnExportWav.disabled = true;
    setStatus("disconnected", "");
    addMsg({who:"system", text:"Disconnected.", sys:true});
  }

  async function tryWebSocketConnect(nick) {
    return new Promise((resolve, reject) => {
      const url = wsUrlGuess();
      ws = new WebSocket(url);
      ws.onopen = () => {
        ws.send(JSON.stringify({type:"join", room: roomId, resume: 0, nickHint: nick.slice(0,12)}));
        resolve();
      };
      ws.onerror = () => reject(new Error("WS error"));
      ws.onclose = () => {
        if (connected) { connected = false; setStatus("disconnected", "dotBad"); }
      };
      ws.onmessage = async (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "welcome") {
            connected = true;
            powChallenge = msg.pow_challenge || null;
            powBits = msg.pow_bits || 16;
            btnDisconnect.disabled = false;
            btnConnect.disabled = true;
            btnSend.disabled = false;
            setStatus("connected (group)", "dotGood");
            addMsg({who:"system", text:`Connected. Group mode ready. PoW ${powBits} bits.`, sys:true});
          } else if (msg.type === "msg") {
            await handleIncomingCipher(msg.ts, msg.payload);
          }
        } catch {}
      };
    });
  }

  async function sendEncryptedPacket(packetBytes) {
    if (!ws || ws.readyState !== 1) return;
    const payloadB64 = bytesToB64(packetBytes);
    if (payloadB64.length > WS_MAX_B64) throw new Error("Packet too large");
    let nonce = "0";
    if (powChallenge) nonce = await computePowNonce(powChallenge, payloadB64, powBits);
    ws.send(JSON.stringify({type:"msg", room: roomId, payload: payloadB64, pow: nonce}));
  }

  // -----------------------------
  // Group bootstrap messages (password-encrypted)
  // -----------------------------
  async function sendHello(nick) {
    const hello = { v:4, kind:"hello", sid:clientId, t:Date.now(), nick:nick.slice(0,32), pub:myPubRawB64 };
    const plain = packPlain(hello);
    const aad = te.encode("room:" + roomId + ":hs");
    const pkt = await encryptWithKey(pwdKeyBytes, plain, aad);
    await sendEncryptedPacket(pkt);
  }

  async function sendSkDist(toSid) {
    // distribute my sender key to a specific peer using pairwise key
    const p = peers[toSid];
    if (!p || !p.pairwiseReady || !mySender) return;
    const dist = { v:4, kind:"skdist", sid:clientId, to:toSid, t:Date.now(), skid:mySender.skid, ck:bytesToB64(mySender.ck), n: mySender.n };
    const plain = packPlain(dist);
    const aad = te.encode("room:" + roomId + ":pair:" + minmax(clientId, toSid));
    const pkt = await encryptWithKey(p.pairKeyBytes, plain, aad);
    await sendEncryptedPacket(pkt);
  }

  async function sendSkReq(toSid) {
    // Request a peer to (re)send their sender key to us.
    const p = peers[toSid];
    if (!p || !p.pairwiseReady) return;
    const req = { v:4, kind:"skreq", sid:clientId, to:toSid, t:Date.now() };
    const plain = packPlain(req);
    const aad = te.encode("room:" + roomId + ":pair:" + minmax(clientId, toSid));
    const pkt = await encryptWithKey(p.pairKeyBytes, plain, aad);
    await sendEncryptedPacket(pkt);
  }

  function minmax(a,b){ return (a<b) ? (a+"|"+b) : (b+"|"+a); }

  // Pairwise secret with peer (for sender-key distribution)
  async function ensurePairwise(peerSid, peerPubKey) {
    if (!peers[peerSid]) peers[peerSid] = {sid:peerSid, pairwiseReady:false, senderReady:false, sender:null, nickHint:"peer"};
    const p = peers[peerSid];
    if (p.pairwiseReady) return;
    const bits = await crypto.subtle.deriveBits({name:"ECDH", public: peerPubKey}, ecdhKeyPair.privateKey, 256);
    const shared = new Uint8Array(bits);
    const salt = await sha256(te.encode("salt:v4:" + roomId + ":" + minmax(clientId, peerSid)));
    const keyBytes = await hkdf(shared, salt, "coolpsk/v4/pairwise/aes", 32);
    p.pairKeyBytes = keyBytes;
    p.pairwiseReady = true;
  }

  // Sender key rotate
  async function rotateSenderKey(initial=false) {
    // new sender chain key
    const skid = hexOf(await sha256(te.encode("skid:" + clientId + ":" + Date.now() + ":" + Math.random()))).slice(0,12);
    const ck = await sha256(concatBytes(te.encode("ckseed:"), crypto.getRandomValues(new Uint8Array(32))));
    mySender = { skid, ck, n: 0 };
    if (!initial) addMsg({who:"system", text:"Rotated sender key. Distributing to peers…", sys:true});
    // distribute to all known peers (pairwise must exist)
    for (const sid of Object.keys(peers)) {
      const p = peers[sid];
      if (p.pairwiseReady) await sendSkDist(sid);
    }
  }

  btnRotate.addEventListener("click", () => rotateSenderKey(false).catch(e => addMsg({who:"system", text:e.message, sys:true})));

  // Sender ratchet functions
  async function senderNextKey(senderObj) {
    const mk = await kdf2(0x02, senderObj.ck);
    senderObj.ck = await kdf2(0x01, senderObj.ck);
    const idx = senderObj.n++;
    return { mk, idx };
  }

  async function senderDecryptFor(peerSender, packetBytes) {
    const aad = te.encode("room:" + roomId + ":gmsg");
    // try skipped first
    let tried=0;
    for (const [idx, mk] of peerSender.skipped) {
      tried++;
      try {
        const plain = await decryptWithKey(mk, packetBytes, aad);
        const obj = unpackPlain(plain);
        peerSender.skipped.delete(idx);
        return obj;
      } catch {}
      if (tried >= 24) break;
    }
    // derive forward up to MAX_SKIP
    let tmpCK = peerSender.ck;
    let tmpN = peerSender.n;
    const derived = [];
    for (let i=0;i<=MAX_SKIP;i++) {
      const mk = await kdf2(0x02, tmpCK);
      const ck2 = await kdf2(0x01, tmpCK);
      derived.push({mk, idx: tmpN});
      try {
        const plain = await decryptWithKey(mk, packetBytes, aad);
        const obj = unpackPlain(plain);
        for (let j=0;j<i;j++) peerSender.skipped.set(derived[j].idx, derived[j].mk);
        // commit forward i+1 steps
        let ck = peerSender.ck;
        let n = peerSender.n;
        for (let s=0;s<=i;s++) { ck = await kdf2(0x01, ck); n++; }
        peerSender.ck = ck;
        peerSender.n = n;
        return obj;
      } catch {
        tmpCK = ck2; tmpN++;
      }
    }
    throw new Error("decrypt failed");
  }

  // -----------------------------
  // Send/receive group messages
  // -----------------------------
  async function sendGroupChat(text) {
    const nick = (nickEl.value || "anon").slice(0,32);
    if (!mySender) throw new Error("no sender key");
    const { mk, idx } = await senderNextKey(mySender);
    const obj = { v:4, kind:"gmsg", t:Date.now(), sid:clientId, skid:mySender.skid, n: idx, seq: ++appSeq, nick, msg:text };
    const plain = packPlain(obj);
    const aad = te.encode("room:" + roomId + ":gmsg");
    const pkt = await encryptWithKey(mk, plain, aad);

    lastPacketForAudio = pkt;
    btnExportWav.disabled = false;

    addMsg({who:nick, text, ts: obj.t, mine:true});
    lastRealSend = Date.now();

    if (pskOnEl.checked && !muteEl.checked) {
      const wav = makeDbpskWavFromPacket(pkt, Number(bitrateEl.value), fecEl.checked);
      playWavBlob(wav);
    }

    await sendEncryptedPacket(pkt);

    // padding timer
    if (!padTimer) {
      padTimer = setInterval(async () => {
        try {
          if (!padTrafficEl.checked) return;
          if ((Date.now() - lastRealSend) < 60000) return;
          if (Math.random() < 0.18) await sendPad();
        } catch {}
      }, 30000);
    }
  }

  async function sendPad() {
    if (!mySender) return;
    const { mk, idx } = await senderNextKey(mySender);
    const obj = { v:4, kind:"pad", t:Date.now(), sid:clientId, skid:mySender.skid, n: idx, seq: ++appSeq, r: bytesToB64(crypto.getRandomValues(new Uint8Array(12))) };
    const plain = packPlain(obj);
    const aad = te.encode("room:" + roomId + ":gmsg");
    const pkt = await encryptWithKey(mk, plain, aad);
    await sendEncryptedPacket(pkt);
  }

  // per-sender replay LRU
  const senderSeenSeq = {}; // sid => Set
  function seenSeq(sid, seq) {
    if (!senderSeenSeq[sid]) senderSeenSeq[sid] = new Set();
    const s = senderSeenSeq[sid];
    const k = String(seq);
    if (s.has(k)) return true;
    s.add(k);
    if (s.size > 512) senderSeenSeq[sid] = new Set(Array.from(s).slice(-400));
    return false;
  }

  async function handleIncomingCipher(ts, payloadB64) {
    if (typeof payloadB64 !== "string" || payloadB64.length > WS_MAX_B64) return;
    const packet = b64ToBytes(payloadB64);
    const h = hexOf(await sha256(packet));
    if (seenPkt.has(h)) return;
    rememberPkt(h);

    lastPacketForAudio = packet;
    btnExportWav.disabled = false;

    if (pskOnEl.checked && !muteEl.checked) {
      const wav = makeDbpskWavFromPacket(packet, Number(bitrateEl.value), fecEl.checked);
      playWavBlob(wav);
    }

    // Attempt to decrypt as:
    // 1) group message using any known peer sender keys (and mine, but mine would usually not come back)
    // 2) password handshake (hello)
    // 3) pairwise skdist using each known pairwise key
    const now = Date.now();

    // 1) group message try all known sender keys (including mine for completeness)
    const senderCandidates = [];
    for (const sid of Object.keys(peers)) if (peers[sid].senderReady) senderCandidates.push({sid, s: peers[sid].sender});
    // we don't store my sender in peers; ignore.

    for (const c of senderCandidates) {
      try {
        const obj = await senderDecryptFor(c.s, packet);
        if (obj && obj.t && Math.abs(now - obj.t) > FRESH_MS && obj.kind !== "pad") return;
        if (obj.kind === "pad") return;
        if (obj.kind === "gmsg" && obj.v === 4) {
          if (seenSeq(obj.sid, obj.seq)) return;
          const who = (obj.nick || "anon").slice(0,32);
          addMsg({who, text:String(obj.msg||""), ts: obj.t || ts || now, mine: obj.sid === clientId});
          return;
        }
      } catch {}
    }

    // 2) password-encrypted hello
    try {
      const aad = te.encode("room:" + roomId + ":hs");
      const plain = await decryptWithKey(pwdKeyBytes, packet, aad);
      const obj = unpackPlain(plain);
      if (obj && obj.t && Math.abs(now - obj.t) > FRESH_MS) return;

      if (obj.kind === "hello" && obj.v === 4) {
        if (obj.sid === clientId) return;
        if (!peers[obj.sid]) peers[obj.sid] = {sid:obj.sid, pairwiseReady:false, senderReady:false, sender:null, nickHint: obj.nick||"peer"};
        const pubRaw = b64ToBytes(obj.pub);
        const peerPubKey = await crypto.subtle.importKey("raw", pubRaw, {name:"ECDH", namedCurve:"P-256"}, true, []);
        await ensurePairwise(obj.sid, peerPubKey);

        // If we have a sender key, distribute it to this new peer
        await sendSkDist(obj.sid);
        await sendSkReq(obj.sid);

        renderPeers();
        return;
      }
    } catch {}

    // 3) pairwise skdist try all pairwise keys
    for (const sid of Object.keys(peers)) {
      const p = peers[sid];
      if (!p.pairwiseReady) continue;
      try {
        const aad = te.encode("room:" + roomId + ":pair:" + minmax(clientId, sid));
        const plain = await decryptWithKey(p.pairKeyBytes, packet, aad);
        const obj = unpackPlain(plain);
        if (obj && obj.t && Math.abs(now - obj.t) > FRESH_MS) continue;

        if (obj.kind === "skdist" && obj.v === 4 && obj.to === clientId) {
          const from = obj.sid;
          if (!peers[from]) peers[from] = {sid:from, pairwiseReady:true, pairKeyBytes:p.pairKeyBytes, senderReady:false, sender:null, nickHint:"peer"};
          const ck = b64ToBytes(obj.ck);
          peers[from].sender = { skid: obj.skid, ck, n: (typeof obj.n === 'number' ? obj.n : 0), skipped: new Map() };
          peers[from].senderReady = true;
          addMsg({who:"system", text:`Sender key received from ${from}.`, sys:true});
          renderPeers();
          return;
        }

        if (obj.kind === "skreq" && obj.v === 4 && obj.to === clientId) {
          // Peer is requesting our current sender key (in case earlier skdist was missed).
          await sendSkDist(obj.sid);
          return;
        }
      } catch {}
    }
  }

  // -----------------------------
  // Buttons
  // -----------------------------
  btnConnect.addEventListener("click", () => connect().catch(e => addMsg({who:"system", text:e.message, sys:true})));
  btnDisconnect.addEventListener("click", () => disconnect());
  btnSend.addEventListener("click", () => {
    const text = (msgEl.value || "").trim();
    if (!text) return;
    msgEl.value = "";
    sendGroupChat(text).catch(e => addMsg({who:"system", text:e.message, sys:true}));
  });
  msgEl.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); btnSend.click(); } });

  btnExportWav.addEventListener("click", async () => {
    if (!lastPacketForAudio) return;
    const wav = makeDbpskWavFromPacket(lastPacketForAudio, Number(bitrateEl.value), fecEl.checked);
    const url = URL.createObjectURL(wav);
    const a = document.createElement("a");
    a.href = url; a.download = "psk_packet.wav";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(url), 2000);
  });

  btnDecodeWav.addEventListener("click", async () => {
    const file = wavInEl.files && wavInEl.files[0];
    if (!file) return;
    if (!pwdKeyBytes || !roomId) { addMsg({who:"system", text:"Connect first.", sys:true}); return; }
    try {
      const packet = await decodeDbpskWavToPacket(file, Number(bitrateEl.value), fecEl.checked);
      lastPacketForAudio = packet;
      addMsg({who:"system", text:"Decoded WAV -> packet. Attempting decrypt…", sys:true});
      await handleIncomingCipher(Date.now(), bytesToB64(packet));
    } catch (e) {
      addMsg({who:"system", text:"WAV decode failed: " + e.message, sys:true});
    }
  });

  wavInEl.addEventListener("change", () => { btnDecodeWav.disabled = !(wavInEl.files && wavInEl.files[0]); });

  updatePwMeter();
  setStatus("disconnected", "");
})();
</script>
</body>
</html>
HTML;
  return str_replace('{{SELF}}', $self, $html);
}

///////////////////////////////
// WebSocket server (CLI) — relay only
///////////////////////////////
function run_websocket_server(string $host, int $port): void {
  if (!is_dir(STORAGE_DIR)) @mkdir(STORAGE_DIR, 0700, true);

  $server = @stream_socket_server("tcp://{$host}:{$port}", $errno, $errstr);
  if (!$server) {
    fwrite(STDERR, "Failed to start server: $errstr ($errno)\n");
    exit(1);
  }
  stream_set_blocking($server, false);
  fwrite(STDOUT, "WS relay listening on {$host}:{$port}\n");

  $clients = [];
  $ipCounts = [];
  $rooms = [];
  $nextClientId = 1;

  while (true) {
    $read = [$server];
    foreach ($clients as $c) $read[] = $c['sock'];
    $write = null; $except = null;

    $n = @stream_select($read, $write, $except, 1);
    if ($n === false) continue;

    if (in_array($server, $read, true)) {
      if (count($clients) >= MAX_TOTAL_CLIENTS) {
        $tmp = @stream_socket_accept($server, 0);
        if ($tmp) @fclose($tmp);
      } else {
        $sock = @stream_socket_accept($server, 0, $peer);
        if ($sock) {
          stream_set_blocking($sock, false);
          $ip = parse_ip($peer);
          $ipCounts[$ip] = ($ipCounts[$ip] ?? 0) + 1;
          if ($ipCounts[$ip] > MAX_CONNS_PER_IP) {
            @fclose($sock);
            $ipCounts[$ip]--;
          } else {
            $cid = $nextClientId++;
            $clients[$cid] = [
              'sock' => $sock,
              'ip' => $ip,
              'hs' => false,
              'buf' => '',
              'rooms' => [],
              'last' => microtime(true),
              'rate' => ['t' => microtime(true), 'count' => 0],
            ];
          }
        }
      }
      $read = array_filter($read, fn($r) => $r !== $server);
    }

    foreach ($read as $sock) {
      $cid = find_client_id($clients, $sock);
      if ($cid === null) continue;

      $data = @fread($sock, 8192);
      if ($data === '' || $data === false) {
        if (feof($sock)) drop_client($clients, $rooms, $ipCounts, $cid);
        continue;
      }

      $clients[$cid]['buf'] .= $data;
      $clients[$cid]['last'] = microtime(true);

      if (!$clients[$cid]['hs']) {
        if (strpos($clients[$cid]['buf'], "\r\n\r\n") !== false) {
          $req = $clients[$cid]['buf'];
          $clients[$cid]['buf'] = '';
          if (!do_handshake($clients[$cid]['sock'], $req)) {
            drop_client($clients, $rooms, $ipCounts, $cid);
            continue;
          }
          $clients[$cid]['hs'] = true;
          send_ws_json($clients[$cid]['sock'], ['type'=>'sys','text'=>'Welcome. Send join to begin.']);
        }
        continue;
      }

      while (true) {
        $frame = ws_read_frame($clients[$cid]['sock'], $clients[$cid]['buf']);
        if ($frame === null) break;
        if ($frame['op'] === 0x8) { drop_client($clients, $rooms, $ipCounts, $cid); break; }
        if ($frame['op'] === 0x9) { ws_send_frame($clients[$cid]['sock'], $frame['payload'], 0xA); continue; }
        if ($frame['op'] !== 0x1) continue;

        if (!allow_rate($clients[$cid]['rate'], 40, 1.0)) { drop_client($clients, $rooms, $ipCounts, $cid); break; }

        $msg = json_decode($frame['payload'], true);
        if (!is_array($msg) || !isset($msg['type'])) continue;
        $type = (string)$msg['type'];

        if ($type === 'ping') { send_ws_json($clients[$cid]['sock'], ['type'=>'pong','t'=>time()]); continue; }

        if ($type === 'join') {
          $room = strtolower(preg_replace('/[^a-f0-9]/i', '', (string)($msg['room'] ?? '')));
          $resume = (int)($msg['resume'] ?? 0);
          if (!valid_room($room)) { send_ws_json($clients[$cid]['sock'], ['type'=>'sys','text'=>'Bad room id.']); continue; }
          $clients[$cid]['rooms'][$room] = true;
          if (!isset($rooms[$room])) {
            $rooms[$room] = ['clients'=>[], 'seq'=>read_last_id($room), 'pow_ch'=>bin2hex(random_bytes(16)), 'pow_bits'=>16];
          }
          $rooms[$room]['clients'][$cid] = true;
          send_ws_json($clients[$cid]['sock'], ['type'=>'welcome','room'=>$room,'pow_challenge'=>$rooms[$room]['pow_ch'],'pow_bits'=>$rooms[$room]['pow_bits'],'backlog'=>[]]);
          continue;
        }

        if ($type === 'msg') {
          $room = strtolower(preg_replace('/[^a-f0-9]/i', '', (string)($msg['room'] ?? '')));
          $payload = (string)($msg['payload'] ?? '');
          $pow = (string)($msg['pow'] ?? '0');

          if (!valid_room($room) || !isset($rooms[$room])) continue;
          if (!isset($rooms[$room]['clients'][$cid])) continue;
          if ($payload === '' || strlen($payload) > MAX_FRAME_B64) continue;

          $raw = base64_decode($payload, true);
          if ($raw === false) continue;
          if (strlen($raw) > 2048) continue;

          if (!pow_ok($rooms[$room]['pow_ch'], $payload, $pow, (int)$rooms[$room]['pow_bits'])) continue;

          $id = ++$rooms[$room]['seq'];
          $ts = (int)(microtime(true) * 1000);

          append_room_log($room, $id, $ts, $payload);
          trim_room_log($room);

          $out = json_encode(['type'=>'msg','room'=>$room,'id'=>$id,'ts'=>$ts,'payload'=>$payload], JSON_UNESCAPED_SLASHES);
          foreach ($rooms[$room]['clients'] as $rcid => $_) {
            if (!isset($clients[$rcid])) continue;
            ws_send_frame($clients[$rcid]['sock'], $out, 0x1);
          }
          continue;
        }
      }
    }

    $now = microtime(true);
    foreach (array_keys($clients) as $cid) if (($now - $clients[$cid]['last']) > 300) drop_client($clients, $rooms, $ipCounts, $cid);
  }
}

function parse_ip(string $peer): string {
  if (preg_match('/^\[([0-9a-f:]+)\]:(\d+)$/i', $peer, $m)) return $m[1];
  if (preg_match('/^([^:]+):(\d+)$/', $peer, $m)) return $m[1];
  return $peer;
}

function find_client_id(array $clients, $sock): ?int {
  foreach ($clients as $cid => $c) if ($c['sock'] === $sock) return (int)$cid;
  return null;
}

function drop_client(array &$clients, array &$rooms, array &$ipCounts, int $cid): void {
  if (!isset($clients[$cid])) return;
  $sock = $clients[$cid]['sock'];
  $ip = $clients[$cid]['ip'];
  foreach ($clients[$cid]['rooms'] as $room => $_) {
    if (isset($rooms[$room]['clients'][$cid])) unset($rooms[$room]['clients'][$cid]);
    if (isset($rooms[$room]) && empty($rooms[$room]['clients'])) unset($rooms[$room]);
  }
  @fclose($sock);
  unset($clients[$cid]);
  if (isset($ipCounts[$ip])) { $ipCounts[$ip]--; if ($ipCounts[$ip] <= 0) unset($ipCounts[$ip]); }
}

function allow_rate(array &$rate, int $limit, float $windowSec): bool {
  $t = microtime(true);
  if (($t - $rate['t']) > $windowSec) { $rate['t'] = $t; $rate['count'] = 0; }
  $rate['count']++;
  return $rate['count'] <= $limit;
}

function do_handshake($sock, string $req): bool {
  if (!preg_match("/Sec-WebSocket-Key:\s*(.+)\r\n/i", $req, $m)) return false;
  $key = trim($m[1]);
  $accept = base64_encode(sha1($key . "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", true));
  $headers = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {$accept}\r\n\r\n";
  @fwrite($sock, $headers);
  return true;
}

function ws_read_frame($sock, string &$buf): ?array {
  $len = strlen($buf);
  if ($len < 2) return null;
  $b1 = ord($buf[0]); $b2 = ord($buf[1]);
  $op = $b1 & 0x0f;
  $masked = ($b2 >> 7) & 1;
  $plen = $b2 & 0x7f;
  $pos = 2;
  if ($plen === 126) { if ($len < $pos + 2) return null; $plen = unpack('n', substr($buf, $pos, 2))[1]; $pos += 2; }
  elseif ($plen === 127) { if ($len < $pos + 8) return null; $plen = (int)unpack('J', substr($buf, $pos, 8))[1]; $pos += 8; }
  $maskKey = '';
  if ($masked) { if ($len < $pos + 4) return null; $maskKey = substr($buf, $pos, 4); $pos += 4; }
  if ($plen > 65535) { $buf = ''; return null; }
  if ($len < $pos + $plen) return null;
  $payload = substr($buf, $pos, $plen);
  $buf = substr($buf, $pos + $plen);
  if ($masked) {
    $out = '';
    for ($i=0; $i<$plen; $i++) $out .= chr(ord($payload[$i]) ^ ord($maskKey[$i % 4]));
    $payload = $out;
  }
  return ['op'=>$op, 'payload'=>$payload];
}

function ws_send_frame($sock, string $payload, int $op = 0x1): void {
  $b1 = chr(0x80 | ($op & 0x0f));
  $len = strlen($payload);
  if ($len < 126) $hdr = $b1 . chr($len);
  elseif ($len <= 65535) $hdr = $b1 . chr(126) . pack('n', $len);
  else $hdr = $b1 . chr(127) . pack('J', $len);
  @fwrite($sock, $hdr . $payload);
}

function send_ws_json($sock, array $obj): void {
  $json = json_encode($obj, JSON_UNESCAPED_SLASHES);
  if ($json === false) return;
  ws_send_frame($sock, $json, 0x1);
}

function valid_room(string $room): bool {
  if ($room === '') return false;
  if (strlen($room) < MIN_ROOM_HEX_LEN || strlen($room) > MAX_ROOM_HEX_LEN) return false;
  return (bool)preg_match('/^[a-f0-9]+$/i', $room);
}

function room_log_path(string $room): string { return STORAGE_DIR . '/' . $room . '.log'; }

function append_room_log(string $room, int $id, int $ts, string $payloadB64): void {
  @file_put_contents(room_log_path($room), $id . "\t" . $ts . "\t" . $payloadB64 . "\n", FILE_APPEND | LOCK_EX);
}

function read_last_id(string $room): int {
  $path = room_log_path($room);
  if (!is_file($path)) return 0;
  $fh = @fopen($path, 'rb');
  if (!$fh) return 0;
  fseek($fh, 0, SEEK_END);
  $size = ftell($fh);
  $line = '';
  for ($i=1; $i<min($size, 8192); $i++) {
    fseek($fh, -$i, SEEK_END);
    if (fgetc($fh) === "\n" && $i > 1) { $line = fgets($fh); break; }
  }
  if ($line === '') { fseek($fh, 0); while (!feof($fh)) { $tmp = fgets($fh); if ($tmp !== false) $line = $tmp; } }
  fclose($fh);
  return ($line && preg_match('/^(\d+)\t/', $line, $m)) ? (int)$m[1] : 0;
}

function trim_room_log(string $room): void {
  $path = room_log_path($room);
  if (!is_file($path)) return;
  $lines = @file($path, FILE_IGNORE_NEW_LINES);
  if (!is_array($lines)) return;
  if (count($lines) <= MAX_LOG_LINES) return;
  $keep = array_slice($lines, -MAX_LOG_LINES);
  @file_put_contents($path, implode("\n", $keep) . "\n", LOCK_EX);
}

function pow_ok(string $challengeHex, string $payloadB64, string $nonceDec, int $bits): bool {
  $nonce = (int)$nonceDec;
  if ($nonce < 0) $nonce = 0;
  $buf = $challengeHex . $payloadB64 . pack('N', $nonce);
  $h = hash('sha256', $buf, true);
  $u = array_values(unpack('C*', $h));
  $n = 0;
  foreach ($u as $b) {
    if ($b === 0) { $n += 8; continue; }
    for ($i=7; $i>=0; $i--) { if (($b & (1<<$i)) === 0) $n++; else break 2; }
  }
  return $n >= $bits;
}
?>
