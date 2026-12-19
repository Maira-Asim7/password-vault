## Install

Password Vault is live on the Microsoft Edge Add-ons store:
**[Install Password Vault on Microsoft Edge](https://microsoftedge.microsoft.com/addons/detail/password-vault/kfhiembanlcdfflllfgnbgmjfioolklh)**

# Password Vault

**A password vault and strength analyzer browser extension for Microsoft Edge and Google Chrome.**
Data Structures project by **Maira Asim**, **Hafsa Noor** and **Marwa Nadeem**.

Everything you save is encrypted with AES-256-GCM and stored only on your own device. No account, no cloud, no tracking.

- Website: https://maira-asim7.github.io/password-vault/
- Privacy policy: https://maira-asim7.github.io/password-vault/privacy.html

![Password Vault popup](store-assets/screenshot-1.png)

## Features

- **Encrypted vault:** save website logins, protected by one master password that is never stored.
- **Password generator:** appears whenever you save or change a website password; choose length (8–64) and character types.
- **Search as you type:** prefix search over every saved website (trie).
- **Current site:** the login for the website in your current tab appears at the top of the popup.
- **Health check:** weakest and oldest passwords first (min-heap).
- **Strength checker:** score, entropy in bits, and a list of issues.
- **Auto-lock:** locks when the popup closes, after 5 idle minutes, and pauses for 30 s after 5 wrong master passwords.
- **Encrypted backup:** export and import an encrypted backup file.

## Data structures (C++)

All data-structure code is in [`cpp-src/vault_core.cpp`](cpp-src/vault_core.cpp) and is compiled to WebAssembly.

| Structure | Implementation | Used for | Time |
|---|---|---|---|
| `HashTable<Entry>` | Separate chaining, FNV-1a hash, grows at 75% load | Store and find each login by website | O(1) average insert / find / erase |
| `Trie` | 128-way ASCII trie | Search websites by prefix | O(prefix length + matches) |
| `MinHeap<AuditItem>` | Array-based binary heap, bottom-up build | Health check: rank by strength and age | O(n) build, O(log n) per pop |

The strength analyzer (`analyze()`) estimates entropy from length and character pool, and penalises sequences (`abc`, `123`), repeated characters and common passwords. The generator (`generatePassword()`) guarantees one character from each chosen group, then shuffles with Fisher–Yates using secure, unbiased randomness.

## How it works

```
popup.html / popup.css / popup.js      the screens
        │  calls
        ▼
vault_core.wasm  (C++: HashTable, Trie, MinHeap, analyzer, generator)
        │  vault text
        ▼
vault-crypto.js  (Web Crypto: PBKDF2-SHA256 600,000 iterations → AES-256-GCM)
        │  encrypted blob
        ▼
chrome.storage.local  (on this device only)
```

- The master password is never stored. It is turned into a key with PBKDF2-SHA256 (600,000 iterations, random 16-byte salt).
- The whole vault, including website names and usernames, is encrypted with AES-256-GCM with a new random 12-byte IV on every save. The format version and iteration count are authenticated, so tampering is detected.
- Permissions: `storage` (save the encrypted vault) and `activeTab` (read the current tab's address when the popup opens). No host permissions, no remote code, no network requests.

## Install

### From the store
Coming soon to Microsoft Edge Add-ons.

### From this repository (developer mode)
1. Download this repository: **Code → Download ZIP**, then extract it.
2. Open `edge://extensions` (or `chrome://extensions`).
3. Turn on **Developer mode**.
4. Click **Load unpacked** and select the `extension` folder.

`extension/vault_core.js` and `extension/vault_core.wasm` are already compiled, so you don't need any tools to run it.

## Build the C++ yourself

Requires [Emscripten](https://emscripten.org/docs/getting_started/downloads.html) (emsdk).

```bat
cd /d C:\path\to\emsdk
emsdk_env.bat
cd /d C:\path\to\password-vault
em++ cpp-src\vault_core.cpp -o extension\vault_core.js -O2 -std=c++17 -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createVaultModule -sENVIRONMENT=web -sALLOW_MEMORY_GROWTH=1 -sFILESYSTEM=0 -sEXPORTED_FUNCTIONS=_malloc,_free -sEXPORTED_RUNTIME_METHODS=UTF8ToString,stringToUTF8,lengthBytesUTF8,HEAPU8
```

Then click **Reload** on the extension in `edge://extensions`.

## Project structure

```
cpp-src/vault_core.cpp     C++ data structures, analyzer, generator
extension/                 the extension (this folder is what gets zipped for the stores)
  manifest.json
  popup.html, popup.css, popup.js
  vault-crypto.js          encryption (Web Crypto)
  vault_core.js/.wasm      compiled C++
  icons/, images/, fonts/
docs/                      website and privacy policy (GitHub Pages)
store-assets/              store screenshots, promo tiles, listing text
```

## Credits

- Fonts: Fraunces, Work Sans and IBM Plex Mono, under the SIL Open Font License (see `extension/fonts/OFL-LICENSES.txt`).
- Built with Emscripten.
