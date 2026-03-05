# BLKWEB
Secure web chat
# Cool PSK Chat (Single-File PHP) — End-to-End Encrypted Group Chat + “PSK Sound” Packets

A **single `index.php` file** that delivers a **mobile + desktop browser chat app** with **end-to-end encryption (E2EE)** and a fun “radio style” feature: every encrypted packet can be **rendered as DBPSK audio**, played through your speakers, and exported/decoded as WAV.

This project is designed to be:
- **Drop-in** for a basic web UI (`/var/www/html/index.php`)
- **Databaseless** (flat-file room logs on disk)
- **Real-time** via a lightweight **PHP WebSocket relay** (run as a daemon)
- **E2EE**: the server only relays ciphertext, it never receives the shared password or message keys

> ⚠️ **HTTPS required** for most browsers: WebCrypto (`crypto.subtle`) is typically only available on **HTTPS** (or `http://localhost`).

---

## Features

### Core chat
- ✅ **E2EE group chat** in the browser (PC + mobile)
- ✅ **No database** — relay stores ciphertext packets in log files
- ✅ **WebSocket push** (no polling) for long conversations
- ✅ **Message padding / length obfuscation**: fixed-size encrypted frames
- ✅ **Traffic padding (optional)**: periodic dummy frames to blur activity patterns
- ✅ **Anti-replay**: packet-hash and per-sender sequence protections

### Crypto & security design
- 🔐 **Shared password** is used only to bootstrap membership and authenticate initial key exchange
- 🔁 **Sender Keys (Signal-style idea)** for efficient group messaging:
  - each sender has a **ratcheting chain key**
  - the sender distributes that chain key securely to peers using pairwise secrets
- 🧱 **DoS resistance**:
  - per-IP connection limits
  - message rate limiting
  - PoW (proof-of-work) per message at the relay

### PSK “cool factor”
- 🔊 **DBPSK audio playback** (300 / 600 / 1200 bit/s)
- 🧩 Optional **Hamming FEC**
- 💾 **Export last packet as WAV**
- 🔁 **Decode generated WAV** back into the encrypted packet and decrypt it (with the room password)

---

## How It Works (High Level)

1. Users visit the website and enter the **same room password**.
2. The browser derives a **room ID** from the password (password is never sent to server).
3. Clients exchange password-protected “hello” packets that contain ephemeral public keys.
4. Clients establish **pairwise secrets** and exchange **sender keys** for group messaging.
5. Each message is encrypted client-side using a ratcheting sender chain key.
6. The PHP relay broadcasts only **ciphertext** to everyone in the room.

---

## Requirements

- PHP 8.x recommended
- Apache (or Nginx) to serve the PHP page
- Ability to run a background PHP process for the WebSocket relay
- HTTPS strongly recommended (WebCrypto)

---

## Installation (Apache, “Just visit the URL”)

### 1) Put the file in your web root
Copy the provided PHP file as:

```bash
sudo cp index.php /var/www/html/index.php
```

> The app is a **single file** — no other PHP files needed.

### 2) Enable required Apache modules

```bash
sudo a2enmod proxy proxy_http proxy_wstunnel ssl
sudo systemctl restart apache2
```

### 3) Proxy `/ws` to the local WebSocket relay

Edit your site config (example: `000-default.conf` and/or your SSL vhost):

```apache
ProxyPreserveHost On

# WebSocket proxy (Apache -> local relay)
ProxyPass /ws ws://127.0.0.1:8081/ws
ProxyPassReverse /ws ws://127.0.0.1:8081/ws
```

Reload Apache:

```bash
sudo systemctl reload apache2
```

### 4) Run the WebSocket relay daemon

Run on localhost only (recommended):

```bash
php /var/www/html/index.php ws 127.0.0.1 8081
```

Or shortcut:

```bash
php /var/www/html/index.php 8081
```

✅ Visitors can now open your normal URL (e.g. `https://yourdomain/`) and the page will connect to:

- `wss://yourdomain/ws` (HTTPS)
- `ws://yourdomain/ws` (HTTP)

---

## HTTPS Notes (Important)

Most mobile/desktop browsers require **HTTPS** for `crypto.subtle`.

If you test over LAN like `http://10.x.x.x/`, WebCrypto may be disabled and you’ll see errors like:

> `Cannot read properties of undefined (reading 'digest')`

Fix:
- Use HTTPS with a real cert (LetsEncrypt) for a domain, **or**
- Use a self-signed cert on LAN and accept the browser warning, **or**
- Use `http://localhost` for local testing

---

## Usage

1. Visit the site in your browser.
2. Enter a **shared room password** (same for everyone).
3. Enter a nickname and press **Connect**.
4. Chat.

### Group behavior
- New participants join by using the same password.
- If someone is removed or you suspect compromise, press:
  - **Rotate Sender Key** (forces new sender key distribution)

### PSK Audio
- Toggle **Play PSK on send/recv**
- Toggle **Mute**
- Select bitrate (300/600/1200)
- Optional **FEC**
- Export/Decode WAV via the PSK tools panel

---

## Running as a System Service (systemd)

Create:

`/etc/systemd/system/coolpskchat.service`

```ini
[Unit]
Description=Cool PSK Chat WebSocket Relay
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/php /var/www/html/index.php ws 127.0.0.1 8081
Restart=always
RestartSec=2
User=www-data
Group=www-data

[Install]
WantedBy=multi-user.target
```

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now coolpskchat
sudo systemctl status coolpskchat
```

---

## Security Notes / Threat Model

- The relay server can see:
  - IP addresses
  - timing/traffic patterns
  - room IDs (derived, not the password itself)
- The relay server **cannot** read:
  - messages
  - nicknames
  - keys
  - sender key material
- Protect your password:
  - Use long passphrases
  - Don’t reuse passwords
- Use HTTPS to avoid downgrade/active network interference.

> This is a “practical secure chat toy” with strong crypto hygiene, but it is **not a formally audited messenger** like Signal.

---

## Troubleshooting

### “Cannot read properties of undefined (reading 'digest')”
You’re not in a secure context. Use **HTTPS** (or `http://localhost`).

### Browser shows `ERR_EMPTY_RESPONSE`
You accidentally opened the WebSocket relay port in a browser.
Serve the page via Apache and run the relay separately.

### Connected on two devices, but messages don’t appear
Make sure you’re using the **group sender-key fixed build** (includes skreq/skdist sync).
Also confirm `/ws` proxy is working and both devices are on HTTPS.

### WebSocket won’t connect
- Check relay is listening: `ss -lntp | grep 8081`
- Check Apache modules enabled: `apachectl -M | grep proxy`
- Check proxy rules for `/ws`

---

## License

Choose a license (MIT recommended) and add `LICENSE` if you plan to publish publicly.
