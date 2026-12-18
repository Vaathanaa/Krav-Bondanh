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
