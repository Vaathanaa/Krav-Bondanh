# Krav-Bondanh

Krav-Bondanh is a private file drive you host on your own server. Use it in a browser to keep personal files private and share files with your team.

A project team can use a **shared workspace** to exchange reports. Each member with access can upload a new draft or download a teammate’s file.

## Who can access files?

- **Personal users** manage files in their own drive.
- **Workspace users** can upload and download files only in their assigned folder.
- **Administrators** create accounts, assign folders, and review upload history.

## How it protects your files

- **In transit** — HTTPS protects transfers over your private Tailscale network.
- **On upload** — The browser and server each calculate a SHA-256 checksum. If the results differ, the server rejects the upload.
- **In storage** — The server encrypts files with AES-256-GCM and checks for changes before each download.

The app uses Python and Flask. SQLite stores account details, upload history, and file checksums. The server holds the key that decrypts your files.

## Try it locally

For this demo, use Git and a recent version of Python 3 on macOS or Linux.

```bash
git clone https://github.com/Vaathanaa/Krav-Bondanh.git
cd Krav-Bondanh/source
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**First setup only** — Create a key for the empty drive and choose an admin password of at least 10 characters.

```bash
python app.py init-file-key
python app.py addadmin admin
```

Start the app from the same terminal.

```bash
python app.py --local
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in as `admin`. Upload a small text file, then download it and compare it with the original.

> Keep the database, stored files, and encryption key out of Git. Back them up securely. If you lose the original key, you cannot decrypt your existing files.

## Connect from another device

Local mode uses HTTP on one computer. For remote access over HTTPS, follow these steps.

1. Connect the server and your device to the same [Tailscale](https://tailscale.com/download) network. Enable MagicDNS and HTTPS certificates.
2. On the server, stop the local demo with Ctrl+C and run `python app.py`.
3. In a second terminal, check `tailscale serve status`. If port 443 is available, run the command below.

```bash
sudo tailscale serve --bg --https=443 http://127.0.0.1:8000
```

On your other device, open the HTTPS address printed by [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) and sign in.

## Project structure

Run the same commands from `source/`. The entry point is `app.py`, and the Flask code lives in `source/krav/`.

| File in `source/krav/` | Where to look |
|---|---|
| `__init__.py` | `create_app()` sets up Flask and connects the modules. |
| `config.py` | Storage paths, upload limits and the session signing key. |
| `routes.py` | URLs and the handlers for personal and shared drives. |
| `auth.py` | Sign-in, password verification, sessions and access checks. |
| `admin.py` | Admin dashboard, account creation and workspace assignments. |
| `transfers.py` | `save_uploads()` and `verified_download()` coordinate file transfers. |
| `crypto.py` | File keys, AES-256-GCM encryption and decryption, and hashing during transfer. |
| `integrity.py` | SHA-256 comparisons and checksums for older files. |
| `files.py` | Filenames, folder access, listings, storage usage and deletion. |
| `database.py` | SQLite connections, tables and upload history. |
| `cli.py` | Server startup and maintenance commands. |

To follow an upload, start with `source/static/js/upload-checksum.js`. It calculates the file's SHA-256 checksum in the browser. On the server, `save_uploads()` calls `encrypt_upload()` to hash and encrypt the file. Then `upload_matches()` checks the server's hash against the browser's checksum before the file is saved.

### Other project files

| Path | Purpose |
|---|---|
| `source/requirements.txt` | Python dependencies. |
| `source/templates/`, `source/static/` | HTML pages, styles and browser scripts. |
| `source/storage/` | Personal drives, shared workspaces and temporary upload staging. |
| `source/users.db` | Accounts, password hashes, upload history and integrity records. |
| `source/file-encryption.key`, `source/secret.key` | File encryption and session signing keys. Keep these private. |
| `tests/test_drive.py` | Tests using a temporary database, keys and files. |

### Run the tests

From the repository root with the Python environment active, run

```sh
python -m unittest discover -s tests -v
```

The tests use Flask's test client. You can run them without starting the server or connecting to the VPN.
