# Krav-Bondanh — private file sharing over Tailscale

Krav-Bondanh is a Python file drive with private folders, shared workspaces and a recycle bin. In the project deployment, the **Mac is the client** and **Arch Linux is the host**. The ISP uses carrier-grade NAT (CGNAT): forwarding a port on the subscriber router alone cannot create an inbound mapping on the ISP router. Both devices join the same Tailscale network, so the Mac can reach the host without publishing the web application on the internet. The Ubuntu instructions below run the same application on an alternative Linux host.

~~~text
Mac browser -> Tailscale on Mac == WireGuard-encrypted path == Tailscale on Arch
                                                                   |
                                                            Waitress :8000
                                                                   |
                                                          Flask, SQLite, storage
~~~

Tailscale attempts a direct connection across NAT and can relay encrypted packets when a direct path is unavailable. A relay still carries end-to-end encrypted traffic. The path can change during a session. Use the host’s Tailscale address or its MagicDNS name from the Mac. Opening localhost on the Mac connects to the Mac itself. The Flask login remains a separate step after the Mac reaches the server. [Tailscale connection types](https://tailscale.com/docs/reference/connection-types)

## Existing Arch host

Install Node.js and npm on the host. Run `npm ci` in `source/` after the first checkout and whenever `package-lock.json` changes. Restart the Python server after updating.

On Arch, `systemctl status tailscaled` checks the VPN service and `tailscale ip -4` prints the address to use on the Mac. Start the application with the existing Python environment, database and file key. The tailnet listener and Mac connection checks in steps 4 and 5 below also apply to Arch; substitute your environment’s Python executable.

## Run the server on Ubuntu

The commands below target **Ubuntu Server 24.04 LTS** with its system Python 3.12. Use an ordinary account with write access to the project for the application commands. Run the package installation and Tailscale administration steps with sudo.

### 1. Prepare the host and join the tailnet

~~~bash
sudo apt update
sudo apt install python3 python3-venv curl ca-certificates nodejs npm
~~~

Install the Tailscale Linux package using the official Ubuntu instructions for your release. Once installed, start the service, sign in to the same tailnet as the Mac, and record the host’s assigned IPv4 address. If the host is already enrolled, check its status first. [Tailscale Linux installation](https://tailscale.com/docs/install/linux)

~~~bash
sudo systemctl enable --now tailscaled
sudo tailscale up
tailscale status
tailscale ip -4
~~~

Permit the intended Mac user or device to reach the server on TCP 8000 in the tailnet policy. If a host firewall filters requests, allow the intended traffic on the Tailscale interface. This host-only service needs no subnet router, exit node or router port-forward for TCP 8000.

### 2. Install the application

Copy the current application source to the host, including templates and static assets. From the project root on Ubuntu, create a fresh Linux virtual environment. A virtual environment copied from the Mac contains platform-specific executables.

~~~bash
cd source
npm ci
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
~~~

Flask serves the routes and pages, Werkzeug provides password and filename helpers, Waitress runs the HTTP server, and cryptography provides AES-GCM. Python includes the SQLite driver and the SHA-256 implementation. PyNaCl decrypts uploads. Flask serves TweetNaCl.js from the npm installation and js-sha256 from `static/js/vendor/`. Browsers load both from the Python server.

### 3. Initialize a fresh installation or restore existing data

**Fresh installation.** Run these commands once from source/. The administrator command prompts for a password of at least 10 characters. Use the Admin page to create shared workspaces and assign workspace users.

~~~bash
.venv/bin/python app.py init-file-key
.venv/bin/python app.py addadmin admin
~~~

**Moving the Arch installation to Ubuntu.** Stop the old app before taking a consistent copy. Restore the matching storage directory, SQLite database and original file-encryption key into the configured locations. Preserve secret.key if you intend to preserve signed sessions. Skip fresh key initialization when restoring encrypted uploads. Protect the file key with mode 0600 and give the service account access. Verify a restored download against its original SHA-256 before retiring the old host.

### 4. Start the private listener

From source/, run the following in Bash. The check prevents startup with an empty host address if Tailscale is disconnected. Keep this terminal open while using the server.

~~~bash
APP_IP=$(tailscale ip -4) && test -n "$APP_IP" &&
  HOST="$APP_IP" PORT=8000 .venv/bin/python app.py
~~~

Waitress prints its listening address. In another Ubuntu terminal, run `ss -lnt 'sport = :8000'` and confirm that the local address is the server’s Tailscale IP. This explicit HOST setting matters because the application defaults to loopback (127.0.0.1) when HOST is omitted.

### 5. Connect from the Mac

Connect Tailscale on the Mac. Replace the placeholder below with the address printed on the **Linux host**. A peer ping tests device connectivity. The HTTP request tests whether the app is listening and the port is permitted. Open the same URL in the browser and sign in with the Flask account.

~~~bash
SERVER_TS_IP='REPLACE_WITH_SERVER_TAILSCALE_IP'
tailscale ping "$SERVER_TS_IP"
curl --max-time 8 -i "http://$SERVER_TS_IP:8000/"
~~~

An unauthenticated request to the drive should redirect to login. To demonstrate the private path, repeat the request from an external network with Tailscale disconnected, then reconnect and retry. For a packet capture, use the Mac’s physical network interface during a known upload or download. Correlate the transfer with the peer or relay reported by Tailscale. A capture on the virtual tunnel interface can show the decrypted inner HTTP stream.

## Project structure

Run the application from `source/`.

| Path | Purpose |
|---|---|
| `source/app.py` | Main Flask routes, authorization, file handling, encryption and administration commands. |
| `source/requirements.txt` | Python packages installed on the host. |
| `source/package.json`, `source/package-lock.json` | Browser encryption dependency installed with `npm ci`. |
| `source/templates/`, `source/static/css/` | Login, personal drive, shared folders, admin and recycle-bin screens and styling. |
| `source/static/js/app.js`, `encrypt-upload.js` in the same directory | Browser upload and progress display, plus a worker that hashes and encrypts each file in 1 MiB chunks. |
| `source/storage/` | Personal directories keyed by user ID, shared workspaces, temporary encrypted upload staging and the recycle bin. |
| `source/users.db` | Accounts, password hashes, upload history, integrity metadata and recycle-bin records. |
| `source/file-encryption.key`, `source/secret.key` | Separate keys for encrypted file contents and Flask session signing. Keep them out of version control. |

## What the app includes

- Login with hashed passwords (Werkzeug), one private folder per user.
- Admins can create user accounts, assign each workspace user to one shared
  root folder, and change an existing user's workspace assignment.
- Admins can create nested folders inside shared workspaces. Workspace users
  can list, upload, and download in their assigned folder and its subfolders;
  they cannot delete files or access other workspaces.
- Standard users can access their personal drive. Shared folders require an administrator or assigned workspace account. Workspace users are restricted to their assigned workspace.
- Uploads are recorded with the uploader, destination, filename, and timestamp.
  File lists show the uploader, and the Admin page shows the latest 100 uploads.
- Deleted files move to the Recycle bin instead of being removed immediately.
  Users can restore or permanently delete their own private files; admins can
  also restore or permanently delete files removed from shared folders.
  Workspace users cannot delete files, and cannot view the shared-folder bin.
- `secure_filename` on every path + traversal check on download/delete.
- CSRF tokens on every state-changing request; HttpOnly/SameSite session cookie.
- Security headers: `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`.
- 2 GB upload limit, unique filename handling (`report (1).pdf`).
- Drag-and-drop upload with progress bar, live search, file-type icons.

## Security notes

- **In transit:** Tailscale protects portal traffic between the Mac and the Linux host.
- **Upload encryption:** The browser encrypts each file before sending it to a
  personal or shared folder. The server receives the encrypted request, verifies
  and decrypts each chunk in memory, and stages it under the separate AES-256-GCM
  storage key. It reports success only after all SHA-256 checks pass and the
  batch is saved. The server can read the file. The filename, size information
  and SHA-256 remain visible inside the HTTP tunnel, as do download contents.
  Use the trusted Tailscale path or HTTPS to protect the page and its public key.
- **Upload API:** Read the session and folder public key from `data-upload-key`
  on the drive page (hex). Reload after a server restart. The documented
  single-process Waitress server generates a fresh transfer secret on startup.
  Send a fresh NaCl box key pair's 32-byte public key followed by authenticated
  ciphertext records in each multipart `files` field. Each record encrypts
  1 MiB with Curve25519-XSalsa20-Poly1305, except for a required shorter last
  record (empty for exact multiples). Its nonce is the first 16 bytes of the
  UTF-8 filename's SHA-256 followed by the zero-based 8-byte big-endian record
  index. Include one plaintext SHA-256 hex digest per file in matching order
  as `sha256`. Plaintext, malformed records and checksum failures return HTTP 422.
- **Stored-file integrity:** Personal and shared uploads get a SHA-256 checksum
  in SQLite. Downloads verify the full file before returning any bytes. A
  missing checksum or mismatch returns HTTP 409. Recycle-bin moves and
  restores preserve the checksum, including when a restored file is renamed.
  Verification uses temporary disk space up to the file size per download.
- **Existing files:** Before enabling downloads after upgrading, confirm the
  stored files against a trusted copy, then run `python app.py baseline-integrity`
  from `source/` with the service stopped. This also covers the recycle bin.
  Running it again only adds missing checksums. The initial baseline records
  the bytes present at that time.
- **Encryption at rest:** New personal and shared uploads use AES-256-GCM
  with a fresh nonce per file. The database holds the nonce, authentication
  tag, and plaintext checksum. Downloads authenticate and verify the whole
  file before serving it. Moving or restoring a file preserves its ciphertext.
  Existing files retain their original format. Names and sizes remain visible.
- **Key setup and recovery:** Run `python app.py init-file-key` once in
  `source/`. The default key is `source/file-encryption.key` (mode 0600);
  set `FILE_KEY_PATH` to use a different location outside storage. Back up the
  key securely and separately from storage and SQLite. Recovery requires
  restoring the original key, database and files from compatible backups.
  Verify recovery by downloading a known file and comparing its SHA-256.
  Plaintext may be present in OS temporary files during verified downloads;
  use an encrypted temporary volume if those files are in scope.
- Keep `storage/`, `users.db` and `secret.key` outside the web root (they are
  already ignored by git).
- Optional extras: nginx with a self-signed TLS cert, fail2ban on login.

### Updating an existing server checkout

The deployment commit removes previously tracked runtime files. **Before the first pull of this update, stop the app and back up the current SQLite database, storage directory and encryption key outside the checkout.** Keep the backup private. After pulling, point `DB_PATH`, `STORAGE_DIR`, `FILE_KEY_PATH` and `SESSION_KEY_PATH` at private paths outside Git. Use a fresh session key. Preserve the original file key with the matching data until you can migrate those files safely. Verify a known download with its original SHA-256 before retiring the backup.

## Deployment security

- Keep the database, uploads and both keys off Git. A previous commit tracked these files. Treat its keys and password hashes as exposed wherever the commit was shared. Rotate the Flask session key, reset affected account passwords, and migrate encrypted files to a new file key using a verified backup. Replacing the old file key in place would make files encrypted with it unreadable. Coordinate history cleanup with everyone who cloned the repository. [GitHub guide to removing sensitive data](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- Set `SESSION_KEY_PATH` to keep the session key outside the checkout or inject a random `SESSION_SECRET_KEY` through the host’s secret manager. Use a private key file (mode 0600) and keep the containing directory private. Restart after rotation so the running process loads the new key. Existing browser sessions will require a fresh sign-in.
- To serve browser HTTPS, run Waitress on loopback behind a trusted HTTPS proxy such as Tailscale Serve and set `SESSION_COOKIE_SECURE=1` for that process. Use the HTTPS URL for sign-in. For the documented direct HTTP setup, constrain access to the tailnet and keep the HTTPS cookie switch disabled. [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve)
- Stored files are delivered as attachments and may include any file type. Content scanning is a separate deployment control. Configure `MAX_UPLOAD_BYTES` to bound the incoming request, including multipart overhead. Waitress and Flask may spool incoming requests to disk before the app verifies them. Put temporary files on a private, capacity-limited volume if needed.

## Access and resource limits

Each personal drive and shared workspace has a 10 GiB quota including its recycle bin. Set `DRIVE_QUOTA_BYTES` to override it. Downloads allow two simultaneous verified streams per server process. Login accepts up to 10 submissions per account and 30 per client address in a five-minute window. Existing roles are preserved on startup; use the local `addadmin` command to grant administrative access.

## Verify the application

From `source/` with the Ubuntu virtual environment installed:

~~~bash
.venv/bin/python app.py where
~~~

To verify the actual tunnel and browser flow, upload a disposable file from the Mac, download a fresh copy and run `shasum -a 256` on both. The two plaintext digests should match. Repeat the download after a recycle-bin restore. A stored ciphertext file has different bytes on disk.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Peer ping succeeds but the browser times out | Verify Waitress is running on the server’s Tailscale IP. Check tailnet port policy and the host firewall. |
| Login loads but uploads fail | Reload the page to refresh the upload key. Check the browser error message, available disk space, service-account write permissions and encryption key availability. |
| Files appear missing after a move | Run `app.py where` with the same environment as the server. Check `STORAGE_DIR` and `DB_PATH`; use absolute paths for overrides. |
| Download reports HTTP 409 or 503 | A 409 indicates missing or failed integrity verification. A missing or incorrect file key can cause 503. Restore the matching data and original key from a trusted backup. |
| Local development on the Mac | Use a Mac-created virtual environment and `HOST=127.0.0.1 PORT=8000 python app.py` for a loopback-only run. Use the Linux host’s tailnet address to test remote access. |
