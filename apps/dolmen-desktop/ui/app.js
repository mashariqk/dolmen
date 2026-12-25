// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"use strict";

const state = {
  status: null,
  snapshots: [],
  slots: [],
  mounts: [],
  streams: [],
  manifest: null,
  selectedSnapshotId: null,
  selectedFile: null,
  view: "overview",
  home: "",
  pendingRepository: "",
  detailGeneration: 0,
  sessionState: "locked",
  modalAction: null,
  modalReturnFocus: null,
  revokeSlotId: null,
  tags: [],
  toastGeneration: 0,
};

function byId(id) {
  return document.getElementById(id);
}

function makeElement(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function setVisible(id, visible) {
  byId(id).hidden = !visible;
}

async function invoke(command, args = {}) {
  if (!window.__TAURI__ || !window.__TAURI__.core) {
    throw new Error("Dolmen's native bridge is unavailable. Open this interface inside the desktop app.");
  }
  return window.__TAURI__.core.invoke(command, args);
}

function clearMessages() {
  state.toastGeneration += 1;
  setVisible("toast", false);
  setVisible("error-banner", false);
  byId("error-banner").textContent = "";
  byId("unlock-error").textContent = "";
  byId("modal-error").textContent = "";
}

function showError(error) {
  const message = error instanceof Error ? error.message : String(error);
  byId("error-banner").textContent = message;
  setVisible("error-banner", true);
  byId("unlock-error").textContent = message;
  byId("modal-error").textContent = message;
}

function showToast(message) {
  const generation = ++state.toastGeneration;
  byId("toast").textContent = message;
  setVisible("toast", true);
  window.setTimeout(() => {
    if (generation === state.toastGeneration) setVisible("toast", false);
  }, 4500);
}

function formatHome(path) {
  if (state.home && (path === state.home || path.startsWith(`${state.home}/`))) {
    return `~${path.slice(state.home.length)}`;
  }
  return path;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[index]}`;
}

function formatDate(seconds) {
  return seconds ? new Date(seconds * 1000).toLocaleString() : "Not available";
}

function formatDuration(milliseconds) {
  if (!milliseconds) return "Not available";
  const seconds = Math.floor(milliseconds / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  return hours > 0 ? `${hours}h ${minutes % 60}m ${seconds % 60}s` : `${minutes}m ${seconds % 60}s`;
}

function snapshotLabel(snapshot) {
  return snapshot.tags.length ? snapshot.tags.join(" · ") : "Untagged snapshot";
}

function selectedRepositoryDescriptor() {
  const repository = state.status && state.status.repository;
  return state.pendingRepository || (repository ? repository.descriptor : "");
}

function renderRepository() {
  const select = byId("repository-select");
  select.replaceChildren();
  const descriptor = selectedRepositoryDescriptor();
  const option = document.createElement("option");
  option.value = descriptor;
  option.textContent = descriptor ? formatHome(descriptor) : "No repository selected";
  select.append(option);
  byId("unlock-repository").textContent = descriptor ? formatHome(descriptor) : "Choose an existing repository or create a new one.";
  byId("unlock-submit").disabled = !descriptor;
}

function renderSession() {
  const unlocked = Boolean(state.status && state.status.unlocked);
  state.sessionState = unlocked ? "unlocked" : "locked";
  const titles = { overview: "Overview", snapshots: "Snapshots", drive: "Shared drive", security: "Unlock slots" };
  byId("list-title").textContent = titles[state.view] || "Overview";
  setVisible("lock-button", unlocked);
  setVisible("unlock-view", !unlocked);
  setVisible("new-snapshot", unlocked && ["overview", "snapshots"].includes(state.view));
  setVisible("browser-tools", ["overview", "snapshots"].includes(state.view));
  setVisible("snapshot-list", ["overview", "snapshots"].includes(state.view));
  setVisible("security-list", state.view === "security");
  setVisible("overview-detail", unlocked && state.view === "overview");
  setVisible("drive-detail", unlocked && state.view === "drive");
  setVisible("security-detail", unlocked && state.view === "security");
  setVisible("empty-detail", unlocked && state.view === "snapshots" && !state.manifest);
  setVisible("snapshot-detail", unlocked && state.view === "snapshots" && Boolean(state.manifest));
  const repository = state.status && state.status.repository;
  const biometric = state.status && state.status.biometric_enrolled && !state.status.lock_requires_human_credential && selectedRepositoryDescriptor() && (!state.pendingRepository || state.pendingRepository === (repository ? repository.descriptor : ""));
  setVisible("biometric-unlock", Boolean(biometric));
  const platform = navigator.userAgent.includes("Windows") ? "Windows Hello" : "Touch ID";
  byId("biometric-unlock").textContent = `Unlock with ${platform}`;
  byId("overview-count").textContent = String(state.snapshots.length);
  byId("snapshot-count").textContent = String(state.snapshots.length);
  byId("mount-count").textContent = String(state.mounts.length);
  renderRepository();
}

function renderSnapshots() {
  const query = byId("snapshot-search").value.trim().toLocaleLowerCase();
  const sorted = state.snapshots.slice().sort((a, b) => b.created_unix - a.created_unix || a.id.localeCompare(b.id));
  const filtered = sorted.filter((snapshot) => {
    const date = new Date(snapshot.created_unix * 1000).toLocaleString().toLocaleLowerCase();
    return !query || snapshot.tags.join(" ").toLocaleLowerCase().includes(query) || date.includes(query);
  });
  byId("list-summary").textContent = filtered.length === 0 ? "No matching snapshots" : `${filtered.length} snapshot${filtered.length === 1 ? "" : "s"}`;
  const list = byId("snapshot-list");
  list.replaceChildren();
  for (const snapshot of filtered) {
    const button = makeElement("button", "", "item-row");
    if (snapshot.id === state.selectedSnapshotId) button.classList.add("selected");
    button.type = "button";
    button.setAttribute("role", "listitem");
    button.append(makeElement("strong", snapshotLabel(snapshot)));
    button.append(makeElement("span", `${formatDate(snapshot.created_unix)} · ${snapshot.file_count} files · ${formatBytes(snapshot.logical_bytes)}`, "item-meta"));
    button.addEventListener("click", () => selectSnapshot(snapshot.id).catch(showError));
    list.append(button);
  }
}

function renderOverview() {
  const repository = byId("overview-repository");
  repository.replaceChildren();
  const descriptor = selectedRepositoryDescriptor();
  repository.append(makeElement("p", "Active repository", "eyebrow"));
  repository.append(makeElement("strong", descriptor ? formatHome(descriptor) : "No repository selected"));
  if (state.status && state.status.active_epoch !== null && state.status.active_epoch !== undefined) {
    repository.append(makeElement("span", `Encryption epoch ${state.status.active_epoch}`, "muted"));
  }
  const mounts = byId("overview-mounts");
  mounts.replaceChildren();
  if (!state.mounts.length) {
    mounts.append(makeElement("p", "No shared drive mounted. Mount to browse metadata and thumbnails instantly.", "muted"));
  }
  for (const mount of state.mounts) {
    const row = makeElement("div", "", "card-row");
    const text = makeElement("div");
    text.append(makeElement("strong", formatHome(mount.mountpoint)));
    text.append(makeElement("small", `${mount.driver} · ${mount.hydration === "MetadataOnly" ? "Metadata only" : "On demand"}`));
    row.append(text);
    const actions = makeElement("div", "", "card-actions");
    const open = makeElement("button", "Open", "secondary");
    open.addEventListener("click", () => revealMount(mount.mountpoint).catch(showError));
    const unmount = makeElement("button", "Unmount", "secondary");
    unmount.addEventListener("click", () => unmountRepository(mount.mountpoint).catch(showError));
    actions.append(open, unmount);
    row.append(actions);
    mounts.append(row);
  }
  const streams = byId("overview-streams");
  streams.replaceChildren();
  if (!state.streams.length) streams.append(makeElement("p", "No active media streams.", "muted"));
  for (const stream of state.streams) {
    const row = makeElement("div", "", "card-row");
    const text = makeElement("div");
    text.append(makeElement("strong", stream.url.split("/").pop() || "Media stream"));
    text.append(makeElement("small", `Expires ${formatDate(stream.expires_unix)}`));
    row.append(text);
    const stop = makeElement("button", "Stop", "secondary");
    stop.addEventListener("click", () => stopStream(stream.id).catch(showError));
    row.append(stop);
    streams.append(row);
  }
  const recent = byId("recent-snapshots");
  recent.replaceChildren();
  for (const snapshot of state.snapshots.slice(0, 5)) {
    const row = makeElement("div", "", "card-row");
    const text = makeElement("div");
    text.append(makeElement("strong", snapshotLabel(snapshot)));
    text.append(makeElement("small", `${formatDate(snapshot.created_unix)} · ${snapshot.file_count} files`));
    row.append(text);
    const open = makeElement("button", "Browse", "secondary");
    open.addEventListener("click", () => selectSnapshot(snapshot.id).catch(showError));
    row.append(open);
    recent.append(row);
  }
}

function renderDrive() {
  const select = byId("mount-snapshot");
  const selected = select.value;
  select.replaceChildren();
  const all = document.createElement("option");
  all.value = "";
  all.textContent = "All snapshots (shared drive)";
  select.append(all);
  for (const snapshot of state.snapshots) {
    const option = document.createElement("option");
    option.value = snapshot.id;
    option.textContent = `${snapshotLabel(snapshot)} · ${formatDate(snapshot.created_unix)}`;
    select.append(option);
  }
  if (Array.from(select.options).some((option) => option.value === selected)) select.value = selected;
  const list = byId("mount-list");
  list.replaceChildren();
  if (!state.mounts.length) list.append(makeElement("p", "No mounted drives.", "muted"));
  for (const mount of state.mounts) {
    const row = makeElement("div", "", "card-row");
    const text = makeElement("div");
    text.append(makeElement("strong", formatHome(mount.mountpoint)));
    text.append(makeElement("small", `${mount.driver} · ${mount.snapshot_id ? "Single snapshot" : "All snapshots"}`));
    row.append(text);
    const actions = makeElement("div", "", "card-actions");
    const mode = makeElement("button", mount.hydration === "MetadataOnly" ? "Allow downloads" : "Metadata only", "secondary");
    mode.addEventListener("click", () => setMountMode(mount).catch(showError));
    const reveal = makeElement("button", "Reveal", "secondary");
    reveal.addEventListener("click", () => revealMount(mount.mountpoint).catch(showError));
    const unmount = makeElement("button", "Unmount", "secondary");
    unmount.addEventListener("click", () => unmountRepository(mount.mountpoint).catch(showError));
    actions.append(mode, reveal, unmount);
    row.append(actions);
    list.append(row);
  }
}

function renderFiles() {
  const files = byId("file-list");
  files.replaceChildren();
  if (!state.manifest) return;
  byId("detail-title").textContent = state.manifest.tags.length ? state.manifest.tags.join(" · ") : "Snapshot files";
  byId("detail-subtitle").textContent = `${formatDate(state.manifest.created_unix)} · ${state.manifest.entries.length} files`;
  for (const file of state.manifest.entries) {
    const row = makeElement("button", "", "file-row");
    row.type = "button";
    if (state.selectedFile && state.selectedFile.path === file.path) row.classList.add("selected");
    row.append(makeElement("span", file.path));
    row.append(makeElement("span", formatBytes(file.size)));
    row.addEventListener("click", () => selectFile(file.path).catch(showError));
    files.append(row);
  }
}

function renderFileInspector() {
  const entry = state.selectedFile;
  setVisible("file-inspector", Boolean(entry));
  if (!entry) return;
  byId("file-name").textContent = entry.path;
  byId("file-size").textContent = formatBytes(entry.size);
  byId("file-modified").textContent = formatDate(entry.modified_unix);
  byId("file-created").textContent = entry.created_unix ? formatDate(entry.created_unix) : "Not available";
  byId("file-mime").textContent = entry.mime_type;
  byId("file-dimensions").textContent = entry.width && entry.height ? `${entry.width} × ${entry.height}` : "Not available";
  byId("file-duration").textContent = formatDuration(entry.duration_ms);
  byId("file-preview").textContent = entry.preview_snippet || "";
  setVisible("file-preview", Boolean(entry.preview_snippet));
  const image = byId("file-thumbnail");
  if (entry.thumbnail) {
    image.src = thumbnailData(entry.thumbnail);
    setVisible("file-thumbnail", true);
  } else {
    image.removeAttribute("src");
    setVisible("file-thumbnail", false);
  }
}

function thumbnailData(thumbnail) {
  const mime = { Bmp: "bmp", Png: "png", Jpeg: "jpeg" }[thumbnail.format] || "bmp";
  const bytes = new Uint8Array(thumbnail.bytes);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 4096) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 4096));
  }
  return `data:image/${mime};base64,${window.btoa(binary)}`;
}

function renderSlots() {
  const humanCount = state.slots.filter((slot) => ["MasterPassword", "Fido2HmacSecret"].includes(slot.kind)).length;
  for (const id of ["security-list", "slot-detail-list"]) {
    const list = byId(id);
    list.replaceChildren();
    for (const slot of state.slots) {
      const row = makeElement("div", "", "file-row");
      const text = makeElement("span", slot.label);
      row.append(text);
      const actions = makeElement("span");
      actions.append(makeElement("span", `${slot.kind} · ${formatDate(slot.created_unix)}`));
      if (humanCount > 1 || !["MasterPassword", "Fido2HmacSecret"].includes(slot.kind)) {
        const revoke = makeElement("button", "Revoke", "secondary");
        revoke.addEventListener("click", () => {
          state.revokeSlotId = slot.id;
          openModal("revoke-slot");
        });
        actions.append(revoke);
      }
      row.append(actions);
      list.append(row);
    }
  }
}

async function refreshStatus() {
  const generation = ++state.detailGeneration;
  const status = await invoke("get_status");
  if (generation !== state.detailGeneration) return;
  state.status = status;
  if (!status.unlocked) {
    state.snapshots = [];
    state.slots = [];
    state.mounts = [];
    state.streams = [];
    state.manifest = null;
    state.selectedSnapshotId = null;
    state.selectedFile = null;
  }
  renderSession();
  renderSnapshots();
  renderOverview();
  renderDrive();
  renderSlots();
  if (status.unlocked) await refreshUnlockedData(generation);
}

async function refreshUnlockedData(existingGeneration) {
  const generation = existingGeneration || ++state.detailGeneration;
  const [snapshots, slots, mounts, streams] = await Promise.all([
    invoke("list_snapshots"),
    invoke("list_slots"),
    invoke("list_mounts"),
    invoke("list_streams"),
  ]);
  if (generation !== state.detailGeneration || state.sessionState !== "unlocked") return;
  state.snapshots = snapshots;
  state.slots = slots;
  state.mounts = mounts;
  state.streams = streams;
  renderSession();
  renderSnapshots();
  renderOverview();
  renderDrive();
  renderSlots();
}

async function selectSnapshot(id) {
  const generation = ++state.detailGeneration;
  clearMessages();
  state.view = "snapshots";
  const manifest = await invoke("inspect_snapshot", { snapshotId: id });
  if (generation !== state.detailGeneration || state.sessionState !== "unlocked") return;
  state.selectedSnapshotId = id;
  state.selectedFile = null;
  state.manifest = manifest;
  renderSession();
  renderSnapshots();
  renderFiles();
  renderFileInspector();
}

async function selectFile(path) {
  clearMessages();
  const snapshotId = state.selectedSnapshotId;
  const generation = ++state.detailGeneration;
  const entry = await invoke("inspect_snapshot_file", { snapshotId, path });
  if (generation !== state.detailGeneration || state.selectedSnapshotId !== snapshotId || state.sessionState !== "unlocked") return;
  state.selectedFile = entry;
  renderFiles();
  renderFileInspector();
}

async function mountRepository() {
  clearMessages();
  const mountpoint = byId("mount-path").value.trim();
  if (!mountpoint) throw new Error("Choose a mount folder or drive first.");
  await invoke("mount_repository", {
    snapshotId: byId("mount-snapshot").value || null,
    mountpoint,
    driver: byId("mount-driver").value,
    metadataOnly: byId("metadata-only").checked,
  });
  await refreshUnlockedData();
  showToast("Shared drive mounted. Metadata and thumbnails are ready.");
}

async function unmountRepository(mountpoint) {
  clearMessages();
  await invoke("unmount_repository", { mountpoint });
  await refreshUnlockedData();
  showToast("Shared drive unmounted.");
}

async function setMountMode(mount) {
  clearMessages();
  await invoke("set_mount_hydration", {
    id: mount.id,
    metadataOnly: mount.hydration !== "MetadataOnly",
  });
  await refreshUnlockedData();
  showToast(mount.hydration === "MetadataOnly" ? "On-demand streaming enabled." : "Cloud downloads blocked for this mount.");
}

async function revealMount(mountpoint) {
  await invoke("reveal_in_file_manager", { path: mountpoint });
}

async function stopStream(id) {
  clearMessages();
  await invoke("stop_stream", { streamId: id });
  await refreshUnlockedData();
}

async function startStream() {
  if (!state.selectedSnapshotId || !state.selectedFile) return;
  const stream = await invoke("start_stream", {
    snapshotId: state.selectedSnapshotId,
    virtualPath: state.selectedFile.path,
  });
  await invoke("open_media", { url: stream.url });
  await refreshUnlockedData();
  showToast("Media opened in your player. Locking revokes the local link.");
}

async function restoreSnapshot() {
  if (!state.selectedSnapshotId) return;
  const target = await invoke("choose_folder", { title: "Choose an empty restore destination" });
  if (!target) return;
  const files = await invoke("restore_snapshot", { snapshotId: state.selectedSnapshotId, target, includes: [] });
  showToast(`Restored ${files} files securely.`);
}

async function restoreFile() {
  if (!state.selectedSnapshotId || !state.selectedFile) return;
  const target = await invoke("choose_folder", { title: "Choose a destination for the restored file" });
  if (!target) return;
  await invoke("restore_snapshot", {
    snapshotId: state.selectedSnapshotId,
    target,
    includes: [state.selectedFile.path],
  });
  showToast("File restored securely.");
}

function navigate(view) {
  state.view = view;
  clearMessages();
  for (const button of document.querySelectorAll(".nav-item")) {
    button.classList.toggle("active", button.dataset.view === view);
  }
  renderSession();
  renderSnapshots();
  renderOverview();
  renderDrive();
  renderSlots();
}

function populateHumanSlots() {
  const select = byId("modal-human-slot");
  select.replaceChildren();
  for (const slot of state.slots.filter((slot) => ["MasterPassword", "Fido2HmacSecret"].includes(slot.kind))) {
    const option = document.createElement("option");
    option.value = String(slot.id);
    option.textContent = slot.label;
    option.dataset.kind = slot.kind;
    select.append(option);
  }
  updateHumanPrompt();
}

function updateHumanPrompt() {
  if (["new-repository", "new-snapshot"].includes(state.modalAction)) {
    setVisible("modal-password-wrap", false);
    return;
  }
  const option = byId("modal-human-slot").selectedOptions[0];
  const needsPassword = !option || option.dataset.kind === "MasterPassword";
  setVisible("modal-password-wrap", needsPassword);
  if (!needsPassword && document.activeElement === byId("modal-password")) {
    byId("modal-submit").focus();
  }
}

function humanProof() {
  const option = byId("modal-human-slot").selectedOptions[0];
  if (!option) throw new Error("No human credential is enrolled.");
  return {
    slot_id: Number(option.value),
    secret: option.dataset.kind === "MasterPassword" ? byId("modal-password").value : null,
  };
}

function updateModalFields() {
  const action = state.modalAction;
  const objectStore = action === "new-repository" && byId("modal-profile").value === "ObjectStore";
  setVisible("modal-path-wrap", action === "new-snapshot" || (action === "new-repository" && !objectStore));
  setVisible("modal-cloud-wrap", objectStore);
  setVisible("modal-profile-wrap", action === "new-repository");
  setVisible("modal-label-wrap", ["add-biometric", "add-yubikey"].includes(action));
  setVisible("modal-new-password-wrap", ["new-repository", "rotate-password"].includes(action));
  setVisible("modal-confirm-password-wrap", ["new-repository", "rotate-password"].includes(action));
  setVisible("modal-tags-wrap", action === "new-snapshot");
  setVisible("modal-require-pin-wrap", action === "add-yubikey");
  setVisible("modal-advance-epoch-wrap", action === "rotate-password");
  setVisible("modal-human-wrap", !["new-repository", "new-snapshot", "recovery-unlock"].includes(action));
  setVisible("modal-password-wrap", !["new-repository", "new-snapshot"].includes(action));
  setVisible("choose-recovery-file", action === "recovery-unlock");
  byId("modal-password-label").textContent = action === "recovery-unlock" ? "Recovery code or exported SVG text" : "Current master password";
  byId("modal-password").autocomplete = action === "recovery-unlock" ? "off" : "current-password";
}

function openModal(action) {
  clearMessages();
  state.modalReturnFocus = document.activeElement;
  state.modalAction = action;
  state.tags = [];
  renderTags();
  const titles = {
    "new-repository": "Create a repository",
    "new-snapshot": "Create a snapshot",
    "add-biometric": "Add this device",
    "add-yubikey": "Add a security key",
    "add-recovery": "Create an offline recovery kit",
    "rotate-password": "Change the master password",
    "recovery-unlock": "Use an offline recovery kit",
    "revoke-slot": "Revoke an unlock slot",
  };
  byId("modal-title").textContent = titles[action];
  const descriptions = {
    "new-repository": "Choose a private destination. Your provider never receives the master key.",
    "new-snapshot": "Choose a folder to back up. Dolmen encrypts files and builds a compact metadata catalog.",
    "recovery-unlock": "Paste the grouped recovery text or choose the exported SVG kit.",
    "revoke-slot": "Confirm with a master password or security key before revoking this unlock slot.",
  };
  byId("modal-description").textContent = descriptions[action] || "Review this action, then confirm with a human credential.";
  byId("modal-path-label").textContent = action === "new-snapshot" ? "Folder to back up" : "Repository folder";
  byId("modal-path").placeholder = action === "new-snapshot" ? "Choose a folder containing your files" : "Choose an empty repository folder";
  byId("modal-path").value = "";
  byId("modal-label").value = action === "add-yubikey" ? "Backup security key" : "This device";
  byId("modal-password").value = "";
  byId("modal-new-password").value = "";
  byId("modal-confirm-password").value = "";
  byId("modal-cloud-uri").value = "";
  byId("modal-cloud-access").value = "";
  byId("modal-cloud-secret").value = "";
  byId("modal-require-pin").checked = true;
  byId("modal-advance-epoch").checked = false;
  byId("modal-submit").textContent = action === "new-snapshot" ? "Create snapshot" : "Continue";
  updateModalFields();
  populateHumanSlots();
  setVisible("modal-backdrop", true);
  window.setTimeout(() => {
    const option = byId("modal-human-slot").selectedOptions[0];
    const needsPassword = !option || option.dataset.kind !== "Fido2HmacSecret";
    const target = ["new-repository", "new-snapshot"].includes(action)
      ? byId("modal-path")
      : (needsPassword ? byId("modal-password") : byId("modal-submit"));
    target.focus();
  }, 0);
}

function closeModal() {
  setVisible("modal-backdrop", false);
  state.modalAction = null;
  for (const input of document.querySelectorAll(".secret-input")) input.value = "";
  if (state.modalReturnFocus && state.modalReturnFocus.isConnected) {
    state.modalReturnFocus.focus();
  }
  state.modalReturnFocus = null;
}

async function submitModal() {
  const action = state.modalAction;
  if (!action) return;
  byId("modal-submit").disabled = true;
  if (action === "new-snapshot") byId("modal-submit").textContent = "Creating snapshot…";
  let createdSnapshotId = null;
  try {
    if (["new-repository", "rotate-password"].includes(action)) {
      const password = byId("modal-new-password").value;
      if (!password) throw new Error("Choose a master password.");
      if (password !== byId("modal-confirm-password").value) throw new Error("The password confirmations do not match.");
    }
    if (action === "new-repository") {
      const objectStore = byId("modal-profile").value === "ObjectStore";
      const repository = objectStore ? byId("modal-cloud-uri").value.trim() : byId("modal-path").value.trim();
      if (!repository) throw new Error("Choose a repository destination.");
      let cloud = null;
      if (objectStore) {
        const accessId = byId("modal-cloud-access").value;
        const secret = byId("modal-cloud-secret").value;
        if (!accessId || !secret) throw new Error("Enter the cloud access key ID and secret access key.");
        cloud = { access_id: accessId, secret };
      }
      await invoke("initialize_repository", {
        repository,
        profile: byId("modal-profile").value,
        cipher: "Aes256Gcm",
        password: byId("modal-new-password").value,
        cloud,
      });
      state.pendingRepository = "";
    } else if (action === "new-snapshot") {
      const source = byId("modal-path").value.trim();
      if (!source) throw new Error("Choose a folder to back up.");
      const report = await invoke("create_snapshot", { sources: [source], tags: state.tags.slice() });
      createdSnapshotId = report.summary.id;
    } else if (action === "add-biometric") {
      await invoke("enroll_biometric", { label: byId("modal-label").value, human: humanProof() });
    } else if (action === "add-yubikey") {
      await invoke("enroll_yubikey", { label: byId("modal-label").value, requirePin: byId("modal-require-pin").checked, human: humanProof() });
    } else if (action === "add-recovery") {
      const output = await invoke("choose_recovery_path");
      if (!output) return;
      await invoke("enroll_recovery", { output, human: humanProof() });
    } else if (action === "rotate-password") {
      const master = state.slots.find((slot) => slot.kind === "MasterPassword");
      if (!master) throw new Error("No master password slot is enrolled.");
      await invoke("rotate_password", {
        slotId: master.id,
        newPassword: byId("modal-new-password").value,
        advanceEpoch: byId("modal-advance-epoch").checked,
        human: humanProof(),
      });
    } else if (action === "revoke-slot") {
      await invoke("revoke_slot", { slotId: state.revokeSlotId, human: humanProof() });
    } else if (action === "recovery-unlock") {
      const repository = selectedRepositoryDescriptor();
      if (!repository) throw new Error("Choose an existing repository before using a recovery kit.");
      await invoke("unlock_repository", { repository, method: "Recovery", secret: byId("modal-password").value });
      state.pendingRepository = "";
    }
    closeModal();
    await refreshStatus();
    if (createdSnapshotId) await selectSnapshot(createdSnapshotId);
    showToast(action === "new-snapshot" ? "Snapshot created and ready to browse." : "Dolmen updated securely.");
  } finally {
    byId("modal-submit").disabled = false;
    byId("modal-submit").textContent = action === "new-snapshot" ? "Create snapshot" : "Continue";
  }
}

async function unlock(method) {
  clearMessages();
  const repository = selectedRepositoryDescriptor();
  if (!repository) throw new Error("Choose an existing repository folder first.");
  const secret = method === "Password" ? byId("unlock-password").value : null;
  await invoke("unlock_repository", { repository, method, secret });
  state.pendingRepository = "";
  byId("unlock-password").value = "";
  await refreshStatus();
}

async function chooseExistingRepository() {
  clearMessages();
  const repository = await invoke("choose_folder", { title: "Choose an existing Dolmen repository" });
  if (repository) {
    state.pendingRepository = repository;
    renderRepository();
    byId("unlock-password").focus();
  }
}

async function chooseRecoveryFile() {
  const contents = await invoke("choose_recovery_file");
  if (contents) byId("modal-password").value = contents;
}

function addTagFromInput() {
  const input = byId("modal-tag-input");
  const values = input.value.split(/[\s,]+/).map((value) => value.trim()).filter(Boolean);
  for (const value of values) {
    const tag = value.slice(0, 64);
    if (state.tags.length < 16 && !state.tags.includes(tag)) state.tags.push(tag);
  }
  input.value = "";
  renderTags();
}

function renderTags() {
  const list = byId("modal-tags");
  list.replaceChildren();
  for (const tag of state.tags) {
    const chip = makeElement("span", "", "tag-chip");
    chip.append(makeElement("span", tag));
    const remove = makeElement("button", "×");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove ${tag}`);
    remove.addEventListener("click", () => {
      state.tags = state.tags.filter((candidate) => candidate !== tag);
      renderTags();
    });
    chip.append(remove);
    list.append(chip);
  }
}

function trapModalFocus(event) {
  if (byId("modal-backdrop").hidden) return;
  if (event.key === "Escape") {
    event.preventDefault();
    closeModal();
    return;
  }
  if (event.key !== "Tab") return;
  const focusable = Array.from(byId("security-modal").querySelectorAll("button, input, select, [tabindex]"))
    .filter((node) => !node.disabled && !node.readOnly && node.getClientRects().length > 0 && node.tabIndex >= 0);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

function bindEvents() {
  for (const button of document.querySelectorAll(".nav-item")) {
    button.addEventListener("click", () => navigate(button.dataset.view));
  }
  byId("new-repository").addEventListener("click", () => openModal("new-repository"));
  byId("new-snapshot").addEventListener("click", () => openModal("new-snapshot"));
  byId("quick-mount").addEventListener("click", () => navigate("drive"));
  byId("add-biometric").addEventListener("click", () => openModal("add-biometric"));
  byId("add-yubikey").addEventListener("click", () => openModal("add-yubikey"));
  byId("add-recovery").addEventListener("click", () => openModal("add-recovery"));
  byId("rotate-password").addEventListener("click", () => openModal("rotate-password"));
  byId("recovery-unlock").addEventListener("click", () => openModal("recovery-unlock"));
  byId("biometric-unlock").addEventListener("click", () => unlock("Biometric").catch(showError));
  byId("yubikey-unlock").addEventListener("click", () => unlock("Yubikey").catch(showError));
  byId("choose-unlock-repository").addEventListener("click", () => chooseExistingRepository().catch(showError));
  byId("choose-recovery-file").addEventListener("click", () => chooseRecoveryFile().catch(showError));
  byId("unlock-form").addEventListener("submit", (event) => {
    event.preventDefault();
    unlock("Password").catch(showError);
  });
  byId("lock-button").addEventListener("click", async () => {
    clearMessages();
    try {
      await invoke("lock_repository", { hard: false });
      await refreshStatus();
    } catch (error) {
      showError(error);
    }
  });
  byId("snapshot-search").addEventListener("input", renderSnapshots);
  byId("mount-repository").addEventListener("click", () => mountRepository().catch(showError));
  byId("choose-mount-path").addEventListener("click", async () => {
    try {
      const path = await invoke("choose_folder", { title: "Choose a shared-drive mount destination" });
      if (path) byId("mount-path").value = path;
    } catch (error) {
      showError(error);
    }
  });
  byId("restore-snapshot").addEventListener("click", () => restoreSnapshot().catch(showError));
  byId("restore-file").addEventListener("click", () => restoreFile().catch(showError));
  byId("start-stream").addEventListener("click", () => startStream().catch(showError));
  byId("modal-close").addEventListener("click", closeModal);
  byId("modal-profile").addEventListener("change", updateModalFields);
  byId("modal-human-slot").addEventListener("change", updateHumanPrompt);
  byId("security-form").addEventListener("submit", (event) => {
    event.preventDefault();
    submitModal().catch(showError);
  });
  byId("choose-modal-path").addEventListener("click", async () => {
    clearMessages();
    try {
      const title = state.modalAction === "new-snapshot" ? "Choose a folder to back up" : "Choose a repository folder";
      const path = await invoke("choose_folder", { title });
      if (path) byId("modal-path").value = path;
    } catch (error) {
      showError(error);
    }
  });
  byId("modal-tag-input").addEventListener("keydown", (event) => {
    if (["Enter", ",", "Tab"].includes(event.key)) {
      event.preventDefault();
      addTagFromInput();
    } else if (event.key === "Backspace" && !byId("modal-tag-input").value && state.tags.length) {
      state.tags.pop();
      renderTags();
    }
  });
  byId("modal-tag-input").addEventListener("blur", addTagFromInput);
  byId("modal-tag-input").addEventListener("paste", () => window.setTimeout(addTagFromInput, 0));
  byId("sidebar-toggle").addEventListener("click", () => {
    const collapsed = byId("app").classList.toggle("sidebar-collapsed");
    window.localStorage.setItem("dolmen-sidebar-collapsed", collapsed ? "true" : "false");
  });
  for (const input of document.querySelectorAll("input[type='password'], input[type='text']")) {
    input.addEventListener("input", () => {
      const clean = input.value.replace(/[\t\r\n]/g, "");
      if (clean !== input.value) input.value = clean;
      clearMessages();
    });
  }
  document.addEventListener("keydown", (event) => {
    trapModalFocus(event);
    if ((event.metaKey || event.ctrlKey) && event.key === "\\") {
      event.preventDefault();
      byId("sidebar-toggle").click();
    }
    if ((event.metaKey || event.ctrlKey) && event.key.toLocaleLowerCase() === "k") {
      event.preventDefault();
      byId("snapshot-search").focus();
    }
    if ((event.metaKey || event.ctrlKey) && event.key.toLocaleLowerCase() === "l" && state.sessionState === "unlocked") {
      event.preventDefault();
      byId("lock-button").click();
    }
  });
}

async function initialize() {
  bindEvents();
  const isMac = navigator.userAgent.includes("Mac");
  byId("sidebar-toggle").textContent = isMac ? "⌘\\" : "Ctrl+\\";
  if (window.localStorage.getItem("dolmen-sidebar-collapsed") === "true") {
    byId("app").classList.add("sidebar-collapsed");
  }
  try {
    state.home = await invoke("get_home_directory");
    await refreshStatus();
  } catch (error) {
    showError(error);
  }
}

initialize();
