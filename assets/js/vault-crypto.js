const encoder = new TextEncoder();
const decoder = new TextDecoder();

const MAGIC = new Uint8Array([0x4e, 0x56, 0x4c, 0x31]); // "NVL1"
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const HEADER_LENGTH = MAGIC.length + 4 + SALT_LENGTH + IV_LENGTH;
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 5000000;

export const KDF_ITERATIONS = 600000;

export class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

function assertCrypto() {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new VaultError("CRYPTO_UNAVAILABLE", "A böngésző nem támogatja a Web Crypto API-t.");
  }
}

async function deriveKey(password, salt, iterations, usages) {
  assertCrypto();
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password.normalize("NFKC")),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

export function packPayload({ imageBytes, imageMime, imageAlt, pdfBytes, pdfMime, filename }) {
  if (!(imageBytes instanceof Uint8Array) || !(pdfBytes instanceof Uint8Array)) {
    throw new VaultError("BAD_DATA", "A csomag tartalma érvénytelen.");
  }

  const meta = {
    v: 1,
    imageMime,
    imageAlt,
    imageLength: imageBytes.byteLength,
    pdfMime,
    pdfLength: pdfBytes.byteLength,
    filename,
  };
  const metaBytes = encoder.encode(JSON.stringify(meta));
  const payload = new Uint8Array(4 + metaBytes.byteLength + imageBytes.byteLength + pdfBytes.byteLength);

  new DataView(payload.buffer).setUint32(0, metaBytes.byteLength, false);
  payload.set(metaBytes, 4);
  payload.set(imageBytes, 4 + metaBytes.byteLength);
  payload.set(pdfBytes, 4 + metaBytes.byteLength + imageBytes.byteLength);

  return payload;
}

export function unpackPayload(payload) {
  if (!(payload instanceof Uint8Array) || payload.byteLength < 4) {
    throw new VaultError("BAD_DATA", "A feloldott csomag sérült.");
  }

  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const metaLength = view.getUint32(0, false);

  if (metaLength === 0 || 4 + metaLength > payload.byteLength) {
    throw new VaultError("BAD_DATA", "A feloldott csomag fejléce sérült.");
  }

  let meta;
  try {
    meta = JSON.parse(decoder.decode(payload.subarray(4, 4 + metaLength)));
  } catch {
    throw new VaultError("BAD_DATA", "A feloldott csomag fejléce sérült.");
  }

  if (
    !meta ||
    meta.v !== 1 ||
    typeof meta.imageMime !== "string" ||
    typeof meta.imageAlt !== "string" ||
    typeof meta.pdfMime !== "string" ||
    typeof meta.filename !== "string" ||
    !Number.isSafeInteger(meta.imageLength) ||
    !Number.isSafeInteger(meta.pdfLength) ||
    meta.imageLength < 0 ||
    meta.pdfLength < 0
  ) {
    throw new VaultError("BAD_DATA", "A feloldott csomag adatai hiányosak.");
  }

  const imageStart = 4 + metaLength;
  const imageEnd = imageStart + meta.imageLength;
  const pdfEnd = imageEnd + meta.pdfLength;

  if (pdfEnd > payload.byteLength) {
    throw new VaultError("BAD_DATA", "A feloldott csomag tartalma csonka.");
  }

  return {
    imageBytes: payload.slice(imageStart, imageEnd),
    imageMime: meta.imageMime,
    imageAlt: meta.imageAlt,
    pdfBytes: payload.slice(imageEnd, pdfEnd),
    pdfMime: meta.pdfMime,
    filename: meta.filename,
  };
}

export async function encryptVault(payload, password, iterations = KDF_ITERATIONS) {
  if (typeof password !== "string" || password.length === 0) {
    throw new VaultError("BAD_PASSWORD", "A jelszó nem lehet üres.");
  }
  if (!(payload instanceof Uint8Array)) {
    throw new VaultError("BAD_DATA", "A titkosítandó csomag érvénytelen.");
  }
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new VaultError("BAD_DATA", "A kulcsderítés paramétere érvénytelen.");
  }

  assertCrypto();

  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const key = await deriveKey(password, salt, iterations, ["encrypt"]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, payload));

  const envelope = new Uint8Array(HEADER_LENGTH + ciphertext.byteLength);
  const view = new DataView(envelope.buffer);

  envelope.set(MAGIC, 0);
  view.setUint32(4, iterations, false);
  envelope.set(salt, 8);
  envelope.set(iv, 24);
  envelope.set(ciphertext, HEADER_LENGTH);

  return envelope;
}

export async function decryptVault(envelope, password) {
  if (typeof password !== "string" || password.length === 0) {
    throw new VaultError("BAD_PASSWORD", "Hibás jelszó.");
  }

  assertCrypto();

  if (!(envelope instanceof Uint8Array)) {
    envelope = new Uint8Array(envelope);
  }

  if (envelope.byteLength < HEADER_LENGTH + 16) {
    throw new VaultError("BAD_DATA", "A titkosított ajándék sérült.");
  }

  for (let index = 0; index < MAGIC.length; index += 1) {
    if (envelope[index] !== MAGIC[index]) {
      throw new VaultError("BAD_DATA", "Ismeretlen vault formátum.");
    }
  }

  const view = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength);
  const iterations = view.getUint32(4, false);

  if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new VaultError("BAD_DATA", "A vault paraméterei érvénytelenek.");
  }

  const salt = envelope.subarray(8, 8 + SALT_LENGTH);
  const iv = envelope.subarray(8 + SALT_LENGTH, HEADER_LENGTH);
  const ciphertext = envelope.subarray(HEADER_LENGTH);
  const key = await deriveKey(password, salt, iterations, ["decrypt"]);

  let plaintext;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext));
  } catch {
    throw new VaultError("BAD_PASSWORD", "Hibás jelszó.");
  }

  return unpackPayload(plaintext);
}
