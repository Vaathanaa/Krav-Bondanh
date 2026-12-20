/* Hash the original file in bounded chunks off the UI thread. */
importScripts("vendor/sha256.js");

self.onmessage = ({ data: file }) => {
  // Use one digest across all chunks so the server can verify the whole file.
  const digest = self.sha256.create();
  const chunkSize = 1024 * 1024;
  const reader = new FileReaderSync();
  let lastPercent = -1;
  for (let offset = 0; offset < file.size; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, file.size);
    digest.update(reader.readAsArrayBuffer(file.slice(offset, end)));
    const percent = Math.floor(100 * end / file.size);
    if (percent !== lastPercent) {
      self.postMessage({ percent });
      lastPercent = percent;
    }
  }
  self.postMessage({ checksum: digest.hex() });
};
