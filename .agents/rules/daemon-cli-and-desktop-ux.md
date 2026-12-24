---
trigger: glob
globs: "crates/dolmen-daemon/**, crates/dolmen-cli/**, apps/dolmen-desktop/**"
---
# Daemon, CLI, and desktop

- CLI and Tauri use the same typed requests and responses, length-prefixed postcard messages, and per-connection X25519/HKDF AEAD sessions authenticated by the private runtime cookie.
- Progress frames precede terminal responses. Every client must consume them without treating a progress frame as the result or losing synchronization for the next request.
- Check shutdown while holding the session mutex on every request. Set shutdown under that same mutex before cold-locking the daemon.
- Keep secrets out of arguments and environment variables. Read echo-disabled TTY input or explicit standard-input pipes into zeroizing buffers. Machine output stays deterministic and secret-free.
- Tauri is offline: CSP includes `connect-src 'none'`, windows enable content protection, and UI assets contain no remote URL literals.
- Build DOM through `document.createElement` and `textContent`. Define every top-level JavaScript function once before registering event listeners.
- Use the Dolmen two-pillar and capstone portal emblem for branding. Shield symbols are only secondary security status indicators.
- Keep IPC, cryptography, hardware prompts, dialogs, and transfers off the UI thread. Give each lock screen one primary action and show biometric unlock only when enrolled on this host and allowed by lock policy.
- Use human repository and snapshot labels in select controls, format home paths as `~/`, contextualize native dialogs, restore stripped save extensions on macOS, and keep human confirmation immediately above security mutation submit buttons.
- Trap Tab and Shift+Tab in active modals, strip tabs and newlines from single-line secrets, and clear stale errors and toasts during navigation.
