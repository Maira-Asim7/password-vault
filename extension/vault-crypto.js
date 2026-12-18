// vault-crypto.js — all encryption happens here, using the browser's built-in Web Crypto.
// The C++ code never sees the master password and never does crypto itself.
//
// Stored blob (in chrome.storage.local, on the user's own device only):
//   { v: 1, kdf: "PBKDF2-SHA256", iter: 600000, salt: <b64 16 bytes>, iv: <b64 12 bytes>, ct: <b64> }
//
// - Key = PBKDF2-SHA256(master password, random per-vault salt, 600,000 iterations) -> AES-256-GCM key
// - Fresh random 12-byte IV on EVERY save
// - Version + iteration count are bound into the GCM tag (additional data), so editing them breaks decryption
// - The master password is never stored anywhere

export const FORMAT_VERSION = 1;
export const PBKDF2_ITERATIONS = 600000;
const MIN_ITERATIONS = 600000;      // refuse blobs that were tampered to use a weaker setting
const MAX_ITERATIONS = 5000000;     // refuse absurd values (would freeze the popup)

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function fromB64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function additionalData(version, iterations) {
  return enc.encode(`pwvault|v${version}|PBKDF2-SHA256|${iterations}`);
}

async function deriveKey(masterPassword, salt, iterations) {
  const pwBytes = enc.encode(masterPassword);
  try {
    const base = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      base,
      { name: 'AES-GCM', length: 256 },
      false,                           // non-extractable: JS cannot read the raw key bytes
      ['encrypt', 'decrypt']
    );
  } finally {
    pwBytes.fill(0);
  }
}

/** Create a brand-new vault session (new random salt). */
export async function createSession(masterPassword) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(masterPassword, salt, PBKDF2_ITERATIONS);
  return { key, salt, iterations: PBKDF2_ITERATIONS };
}

/** Encrypt the vault text produced by C++ vault_save(). Returns the blob to store. */
export async function seal(session, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = enc.encode(plaintext);
  try {
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: additionalData(FORMAT_VERSION, session.iterations) },
      session.key, pt
    );
    return {
      v: FORMAT_VERSION, kdf: 'PBKDF2-SHA256', iter: session.iterations,
      salt: toB64(session.salt), iv: toB64(iv), ct: toB64(new Uint8Array(ct))
    };
  } finally {
    pt.fill(0);
  }
}

/** Check a stored/imported blob has the right shape before using it. Throws 'BAD_FORMAT'. */
export function validateBlob(blob) {
  const ok = blob && typeof blob === 'object'
    && blob.v === FORMAT_VERSION && blob.kdf === 'PBKDF2-SHA256'
    && Number.isInteger(blob.iter) && blob.iter >= MIN_ITERATIONS && blob.iter <= MAX_ITERATIONS
    && typeof blob.salt === 'string' && typeof blob.iv === 'string' && typeof blob.ct === 'string';
  if (!ok) throw new Error('BAD_FORMAT');
  let salt, iv;
  try { salt = fromB64(blob.salt); iv = fromB64(blob.iv); fromB64(blob.ct); }
  catch { throw new Error('BAD_FORMAT'); }
  if (salt.length !== 16 || iv.length !== 12) throw new Error('BAD_FORMAT');
}

/** Unlock: returns { session, plaintext }. Throws 'WRONG_PASSWORD' or 'BAD_FORMAT'. */
export async function open(masterPassword, blob) {
  validateBlob(blob);
  const salt = fromB64(blob.salt);
  const key = await deriveKey(masterPassword, salt, blob.iter);
  let ptBuf;
  try {
    ptBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(blob.iv), additionalData: additionalData(blob.v, blob.iter) },
      key, fromB64(blob.ct)
    );
  } catch {
    // GCM cannot tell "wrong password" from "file was tampered with" — both fail here.
    throw new Error('WRONG_PASSWORD');
  }
  const bytes = new Uint8Array(ptBuf);
  try {
    return { session: { key, salt, iterations: blob.iter }, plaintext: dec.decode(bytes) };
  } finally {
    bytes.fill(0);
  }
}
