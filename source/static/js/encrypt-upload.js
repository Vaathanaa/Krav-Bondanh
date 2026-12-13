/* TweetNaCl.js 1.0.3 works on HTTP over Tailscale as well as HTTPS. */
importScripts("vendor/sha256.js", "vendor/nacl-fast.js");

self.onmessage = ({ data: { file, uploadKey } }) => {
  if (!/^[0-9a-f]{64}$/.test(uploadKey)) throw new Error("Invalid upload key");
  const recipient = Uint8Array.from(uploadKey.match(/../g), hex => parseInt(hex, 16));
  const sender = nacl.box.keyPair();
  const sharedKey = nacl.box.before(recipient, sender.secretKey);
  const parts = [sender.publicKey];
  const digest = self.sha256.create();
  const chunkSize = 1024 * 1024;
  const reader = new FileReaderSync();

  // Bind the multipart filename and record order to this file's unique key.
  const filename = file.name.replace(/["\r\n\\]/g, "_");
  const nonce = new Uint8Array(nacl.box.nonceLength);
  nonce.set(self.sha256.array(filename).slice(0, 16));
  const counter = new DataView(nonce.buffer);
  // Always include a short final record, even when file.size is a multiple of 1 MiB.
  for (let offset = 0; offset <= file.size; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, file.size);
    const chunk = new Uint8Array(reader.readAsArrayBuffer(file.slice(offset, end)));
    digest.update(chunk);
    counter.setBigUint64(16, BigInt(offset / chunkSize));
    const record = nacl.box.after(chunk, nonce, sharedKey);
    parts.push(new Blob([record]));
    self.postMessage({ percent: file.size ? Math.floor(100 * end / file.size) : 100 });
  }
  self.postMessage({ filename, checksum: digest.hex(), ciphertext: new Blob(parts) });
};
