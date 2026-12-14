# Krav-Bondanh — private file sharing over Tailscale

Krav-Bondanh is a Python file drive with private folders, shared workspaces and a recycle bin. In the project deployment, the **Mac is the client** and **Arch Linux is the host**. The ISP uses carrier-grade NAT (CGNAT), so forwarding a port on the home router alone cannot establish an inbound connection. Both devices join the same Tailscale network, so the Mac can reach the host without publishing the web application on the internet. The Ubuntu instructions below run the same application on an alternative Linux host.

~~~text
Mac browser  ── HTTPS inside Tailscale's WireGuard tunnel ──>  Tailscale Serve on Arch (443)
                                                                      |
                                                          HTTP on 127.0.0.1:8000
                                                                      |
                                                            Waitress and Flask
                                                                      |
                                                      SQLite and AES-256-GCM files
~~~

The browser handles TLS automatically. Tailscale Serve ends the HTTPS connection on the Linux host and forwards the request to Flask on the same machine. No transfer key setup, browser extension or Node.js installation is required. The user still signs in with a drive account.

## Diagrams and reports

Open the [editable Draw.io file](output/Krav-Bondanh.drawio) in diagrams.net. Its three pages follow a file from the Mac to the Arch host and back.

| Page | What to look for |
|---|---|
| [Overview](output/Krav-Bondanh-Overview.png) | How a user connects, signs in and chooses an action. |
| [Upload](output/Krav-Bondanh-Upload.png) | Where TLS ends, when Flask compares SHA-256 and why a failed check stops the whole batch. |
| [Download](output/Krav-Bondanh-Download.png) | How Flask verifies a stored file before sending it over HTTPS. |

The [project report (PDF)](output/pdf/Krav-Bondanh-Project-Report.pdf) follows a 35-byte file through a successful transfer and a failed integrity check. The [editable Word report](docs/Krav-Bondanh-Final-Project-Report.docx) includes the recovery exercise and a plan for testing the live connection.

## What happens during an upload

1. The user connects to Tailscale, opens the drive’s HTTPS address and signs in. The browser verifies the server certificate and handles TLS automatically.
2. A browser worker reads the file in 1 MiB chunks and calculates one SHA-256 checksum. The browser sends the original file and checksum over HTTPS inside the WireGuard tunnel.
3. Tailscale Serve ends TLS on Arch. It sends the request to Waitress on the same host. Flask checks the session, folder access and CSRF token.
4. Flask hashes the received bytes while writing an encrypted temporary file with AES-256-GCM. Each file gets a fresh nonce. The server keeps the storage key.
5. Once every checksum matches and the drive has room, Flask saves the encrypted files and records their checksums, nonces and authentication tags in SQLite. A checksum mismatch rejects the batch with HTTP 422.

On download, Flask decrypts the stored file, verifies the authentication tag and checks the SHA-256 digest before it sends the file. Tailscale Serve returns the verified bytes to the browser over HTTPS.

## Update an existing Arch host

Stop the old app and back up the database, storage and original encryption key together outside the checkout. Read [Updating an existing server checkout](#updating-an-existing-server-checkout) if you have an older checkout with tracked data. Preserve the service's existing data paths and key. **Skip key initialization when upgrading.**

From the project root on Arch, use your existing Python environment. Replace `venv` with `.venv` if needed.

~~~bash
git pull --ff-only origin main
cd source
source venv/bin/activate
python -m pip install -r requirements.txt
python app.py
~~~

Keep the application running, or restart its service with the same settings. Follow [Enable HTTPS](#enable-https) on the Linux host. The old `http://<tailscale-ip>:8000` address no longer serves the drive.

## Install on a new Linux host

These package commands target Ubuntu Server 24.04 LTS. Use a regular account for the application.

~~~bash
sudo apt update
sudo apt install python3 python3-venv curl ca-certificates
~~~

Install [Tailscale for Linux](https://tailscale.com/docs/install/linux), then join the same tailnet as the Mac.

~~~bash
sudo systemctl enable --now tailscaled
sudo tailscale up
tailscale status
~~~

From the project root, create a virtual environment on Linux.

~~~bash
cd source
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
~~~

**For an empty drive only**, create the storage key and first administrator. Choose a password of at least 10 characters. Back up the key privately.

~~~bash
.venv/bin/python app.py init-file-key
.venv/bin/python app.py addadmin admin
~~~

**When moving an existing drive**, stop the original app and restore the matching database, storage and original file key into the configured locations. Keep the key readable only by the service account (mode 0600). Verify a restored download against the original SHA-256 before retiring the old host.

Start the application from `source/` and keep it running.

~~~bash
.venv/bin/python app.py
~~~

## Enable HTTPS

On the tailnet, enable MagicDNS and [HTTPS certificates](https://tailscale.com/docs/how-to/set-up-https-certificates). Permit the intended users or devices to reach the Linux host on TCP 443. [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) keeps the drive private to allowed tailnet clients. Leave Funnel disabled.

In a second terminal on the **Linux host**, check `tailscale serve status` first. If another service uses HTTPS port 443, resolve that conflict before assigning the drive to it. For an unused port 443, run these commands once.

~~~bash
sudo tailscale serve --bg --https=443 http://127.0.0.1:8000
tailscale serve status
~~~

Complete any setup prompt from Tailscale. Waitress binds only to `127.0.0.1` and ignores old `HOST` overrides. If you set `PORT`, use the same port in the Serve target. Keep the backend port private.

On the **Mac**, connect to Tailscale and open the exact `https://…ts.net` URL printed by Serve. The browser should show the login page. Use the DNS name so the certificate matches. To check the redirect before signing in, substitute that URL below.

~~~bash
curl -I 'https://your-host.your-tailnet.ts.net/'
~~~

An unauthenticated request should redirect to `/login`. To demonstrate the private path, repeat the request with Tailscale disconnected and then reconnect. A packet capture on the virtual interface shows TLS traffic. Only the local hop from Serve to Waitress uses plain HTTP.

## Local development

For a browser on the same machine, run `python app.py --local` from `source/` with the virtual environment active. Open `http://127.0.0.1:8000`. This mode allows HTTP and disables the Secure cookie flag for local testing. Use the default mode for the Linux server.

## Project structure

Run the application from `source/`.

| Path | Purpose |
|---|---|
| `source/app.py` | Main Flask routes, authorization, file handling, encryption and administration commands. |
| `source/requirements.txt` | Python packages installed on the host. |
| `source/templates/`, `source/static/css/` | Login, personal drive, shared folders, admin and recycle-bin screens and styling. |
| `source/static/js/app.js`, `source/static/js/upload-checksum.js` | Upload progress and a browser worker that computes SHA-256 in 1 MiB chunks. |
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
- CSRF tokens on every state-changing request and HttpOnly, SameSite session cookies with Secure enabled by default.
- Security headers: `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store`.
- 2 GiB request limit including multipart overhead, unique filename handling (`report (1).pdf`).
- Drag-and-drop upload with progress bar, live search, file-type icons.

## Security notes

- **In transit.** HTTPS protects sign-in, file contents, filenames and checksums between the browser and Tailscale Serve. Tailscale also encrypts the device-to-device traffic with WireGuard. The server can read the files.
- **Upload integrity.** A browser worker computes SHA-256 over the original bytes. Flask calculates SHA-256 again while writing a temporary AES-256-GCM encrypted copy. The drive saves the batch only after every checksum matches and the quota check passes. SHA-256 checks the bytes. TLS authenticates the server and protects the transfer.
- **Upload API.** Send the authenticated session cookie and `X-CSRF` token with a multipart HTTPS POST. Include one `files` field per original file and a matching `sha256` field with 64 hexadecimal characters in the same order. Missing, malformed or mismatched checksums return HTTP 422.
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

### Updating an existing server checkout

An earlier deployment commit removed previously tracked runtime files. **Before the first pull of this update, stop the app and back up the current SQLite database, storage directory and encryption key outside the checkout.** Keep the backup private. If you move the saved data outside Git, restore the matching files there and set `DB_PATH`, `STORAGE_DIR`, `FILE_KEY_PATH` and `SESSION_KEY_PATH` before starting the server. Use a fresh session key. Preserve the original file key with the matching data until you can migrate those files safely. Verify a known download with its original SHA-256 before retiring the backup.

## Deployment security

- Keep the database, uploads and both keys off Git. A previous commit tracked these files. Treat its keys and password hashes as exposed wherever the commit was shared. Rotate the Flask session key, reset affected account passwords, and migrate encrypted files to a new file key using a verified backup. Replacing the old file key in place would make files encrypted with it unreadable. Coordinate history cleanup with everyone who cloned the repository. [GitHub guide to removing sensitive data](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- Set `SESSION_KEY_PATH` to keep the session key outside the checkout or inject a random `SESSION_SECRET_KEY` through the host’s secret manager. Use a private key file (mode 0600) and keep the containing directory private. Restart after rotation so the running process loads the new key. Existing browser sessions will require a fresh sign-in.
- In server mode, Waitress trusts one proxy on `127.0.0.1` for the HTTPS scheme and client IP. Keep this host trusted. Flask rejects direct HTTP, sets Secure session cookies and sends HSTS over HTTPS.
- Stored files are delivered as attachments and may include any file type. Content scanning is a separate deployment control. Configure `MAX_UPLOAD_BYTES` to bound the incoming request, including multipart overhead. Waitress and Flask may temporarily write plaintext request bodies to disk before storage encryption. Put temporary files on a private, capacity-limited volume if needed.

## Access and resource limits

Each personal drive and shared workspace has a 10 GiB quota including its recycle bin. Set `DRIVE_QUOTA_BYTES` to override it. Downloads allow two simultaneous verified streams per server process. Login accepts up to 10 submissions per account and 30 per client address in a five-minute window. Existing roles are preserved on startup; use the local `addadmin` command to grant administrative access.

## Verify the application

To inspect the configured paths, run this from `source/` with the Ubuntu virtual environment installed.

~~~bash
.venv/bin/python app.py where
~~~

Local Chrome checks used a test HTTPS proxy. They verified uploads and downloads in personal and shared folders. A one-byte change to the encrypted sample caused HTTP 409. Restoring the original encrypted copy made the download succeed again.

To verify the actual tunnel and browser flow, upload a disposable file from the Mac, download a fresh copy and run `shasum -a 256` on both. The two plaintext digests should match. Repeat the download after a recycle-bin restore. A stored ciphertext file has different bytes on disk.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Peer ping succeeds but the browser times out | Check the HTTPS URL from `tailscale serve status`, access to port 443 and the Waitress listener on `127.0.0.1:8000`. |
| Login loads but uploads fail | Reload the page after upgrading. Check the browser error message, available disk space, write permissions and storage key. |
| Files appear missing after a move | Run `app.py where` with the same environment as the server. Check `STORAGE_DIR` and `DB_PATH`; use absolute paths for overrides. |
| Download reports HTTP 409 or 503 | A 409 indicates missing or failed integrity verification. A missing or incorrect file key can cause 503. Restore the matching data and original key from a trusted backup. |
| Direct HTTP returns 403 | Open the HTTPS URL printed by `tailscale serve status`. For same-machine development only, use `python app.py --local`. |
