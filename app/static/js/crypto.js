/**
 * SharePad Client-Side End-to-End Encryption (Web Crypto API)
 * - AES-256-GCM authenticated encryption
 * - PBKDF2-SHA256 password-based key derivation
 * - Fresh 96-bit (12-byte) IV for every encryption operation
 * - Keys never leave the browser and are never stored in localStorage
 */
const SharePadCrypto = (() => {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function toBase64Url(bytes) {
    const chunks = [];
    const chunkSize = 8192;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
    }
    return btoa(chunks.join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromBase64Url(str) {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  async function generateKey() {
    const key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
    return { key, keyB64: toBase64Url(raw) };
  }

  async function importKey(keyB64) {
    const raw = fromBase64Url(keyB64);
    if (raw.length !== 32) {
      throw new Error("Invalid encryption key length");
    }
    return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
  }

  function generateSalt() {
    return crypto.getRandomValues(new Uint8Array(16));
  }

  async function deriveKeyFromPassword(password, saltBytes, iterations = 600000, algo = "pbkdf2") {
    if (algo === "argon2id" && window.hashwasm && window.hashwasm.argon2id) {
      const rawHash = await window.hashwasm.argon2id({
        password,
        salt: saltBytes,
        parallelism: 1,
        iterations: Math.max(1, Math.min(iterations, 10)),
        memorySize: 65536,
        hashLength: 32,
        outputType: "binary",
      });
      return crypto.subtle.importKey("raw", rawHash, { name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]);
    }

    const baseKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: algo === "argon2id" ? 600000 : iterations,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function generateECDHKeyPair() {
    return crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveKey"]
    );
  }

  async function deriveSharedAESKey(privateKey, peerPublicKeyJwk) {
    const peerKey = await crypto.subtle.importKey(
      "jwk",
      peerPublicKeyJwk,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    return crypto.subtle.deriveKey(
      { name: "ECDH", public: peerKey },
      privateKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptBytes(plainBytes, cryptoKey) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipherBuffer = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      cryptoKey,
      plainBytes
    );
    return {
      ciphertext: toBase64Url(new Uint8Array(cipherBuffer)),
      iv: toBase64Url(iv),
    };
  }

  async function decryptBytes(ciphertextB64, ivB64, cryptoKey) {
    const ciphertext = fromBase64Url(ciphertextB64);
    const iv = fromBase64Url(ivB64);
    const plainBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      cryptoKey,
      ciphertext
    );
    return new Uint8Array(plainBuffer);
  }

  async function encryptText(plaintext, cryptoKey) {
    return encryptBytes(encoder.encode(plaintext), cryptoKey);
  }

  async function decryptText(ciphertextB64, ivB64, cryptoKey) {
    const plainBytes = await decryptBytes(ciphertextB64, ivB64, cryptoKey);
    return decoder.decode(plainBytes);
  }

  return {
    toBase64Url,
    fromBase64Url,
    generateKey,
    importKey,
    generateSalt,
    deriveKeyFromPassword,
    generateECDHKeyPair,
    deriveSharedAESKey,
    encryptBytes,
    decryptBytes,
    encryptText,
    decryptText,
  };
})();
