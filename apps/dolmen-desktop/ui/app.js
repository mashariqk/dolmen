// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"use strict";

const state = {
  status: null,
  snapshots: [],
  slots: [],
  manifest: null,
  selectedSnapshotId: null,
  view: "overview",
  home: "",
  pendingRepository: "",
  detailGeneration: 0,
  sessionState: "locked",
  modalAction: null,
  toastGeneration: 0,
};

function byId(id) {
  return document.getElementById(id);
}

function makeElement(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) {
    node.className = className;
  }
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
  state.toastGeneration += 1;
  const generation = state.toastGeneration;
  byId("toast").textContent = message;
  setVisible("toast", true);
  window.setTimeout(() => {
    if (generation === state.toastGeneration) {
      setVisible("toast", false);
    }
  }, 4500);
}

function formatHome(path) {
  if (state.home && path.startsWith(state.home)) {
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
  setVisible("lock-button", unlocked);
  setVisible("unlock-view", !unlocked);
  setVisible("new-snapshot", unlocked && state.view !== "security");
  setVisible("browser-tools", state.view !== "security");
  setVisible("snapshot-list", state.view !== "security");
  setVisible("security-list", state.view === "security");
  setVisible("security-detail", state.view === "security" && unlocked);
  setVisible("empty-detail", unlocked && state.view !== "security" && !state.manifest);
  setVisible("snapshot-detail", unlocked && state.view !== "security" && Boolean(state.manifest));
  const biometric = state.status && state.status.biometric_enrolled && !state.status.lock_requires_human_credential && selectedRepositoryDescriptor();
  setVisible("biometric-unlock", Boolean(biometric));
  const platform = navigator.userAgent.includes("Windows") ? "Windows Hello" : "Touch ID";
  byId("biometric-unlock").textContent = `Unlock with ${platform}`;
  byId("overview-count").textContent = String(state.snapshots.length);
  byId("snapshot-count").textContent = String(state.snapshots.length);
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
    button.append(makeElement("strong", snapshot.tags.length ? snapshot.tags.join(" · ") : "Untagged snapshot"));
    button.append(makeElement("span", `${new Date(snapshot.created_unix * 1000).toLocaleString()} · ${snapshot.file_count} files · ${formatBytes(snapshot.logical_bytes)}`, "item-meta"));
    button.addEventListener("click", () => selectSnapshot(snapshot.id));
    list.append(button);
  }
}

function renderFiles() {
  const manifest = state.manifest;
  const select = byId("media-file");
  const files = byId("file-list");
  select.replaceChildren();
  files.replaceChildren();
  if (!manifest) return;
  byId("detail-title").textContent = manifest.tags.length ? manifest.tags.join(" · ") : "Snapshot files";
  byId("detail-subtitle").textContent = `${new Date(manifest.created_unix * 1000).toLocaleString()} · ${manifest.files.length} files`;
  const mediaExtensions = ["mp4", "mkv", "mov", "webm", "avi", "m4v", "mp3", "flac"];
  const media = manifest.files.filter((file) => mediaExtensions.includes(file.path.split(".").pop().toLocaleLowerCase()));
  for (const file of media) {
    const option = document.createElement("option");
    option.value = file.path;
    option.textContent = file.path;
    select.append(option);
  }
  byId("start-stream").disabled = media.length === 0;
  for (const file of manifest.files) {
    const row = makeElement("div", "", "file-row");
    row.append(makeElement("span", file.path));
    row.append(makeElement("span", formatBytes(file.size)));
    files.append(row);
  }
}

function renderSlots() {
  for (const id of ["security-list", "slot-detail-list"]) {
    const list = byId(id);
    list.replaceChildren();
    for (const slot of state.slots) {
      const row = makeElement("div", "", "file-row");
      row.append(makeElement("span", slot.label));
      row.append(makeElement("span", `${slot.kind} · ${new Date(slot.created_unix * 1000).toLocaleDateString()}`));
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
    state.manifest = null;
    state.selectedSnapshotId = null;
    renderSnapshots();
    renderSlots();
  }
  renderSession();
  if (status.unlocked) {
    await refreshUnlockedData(generation);
  }
}

async function refreshUnlockedData(existingGeneration) {
  const generation = existingGeneration || ++state.detailGeneration;
  const [snapshots, slots] = await Promise.all([invoke("list_snapshots"), invoke("list_slots")]);
  if (generation !== state.detailGeneration || state.sessionState !== "unlocked") return;
  state.snapshots = snapshots;
  state.slots = slots;
  renderSession();
  renderSnapshots();
  renderSlots();
}

async function selectSnapshot(id) {
  const generation = ++state.detailGeneration;
  clearMessages();
  const manifest = await invoke("inspect_snapshot", { snapshotId: id });
  if (generation !== state.detailGeneration || state.sessionState !== "unlocked") return;
  state.selectedSnapshotId = id;
  state.manifest = manifest;
  renderSession();
  renderSnapshots();
  renderFiles();
}

function navigate(view) {
  state.view = view;
  clearMessages();
  for (const button of document.querySelectorAll(".nav-item")) {
    button.classList.toggle("active", button.dataset.view === view);
  }
  byId("list-title").textContent = view === "security" ? "Unlock slots" : "Snapshots";
  renderSession();
  renderSnapshots();
  renderSlots();
}

function populateHumanSlots() {
  const select = byId("modal-human-slot");
  select.replaceChildren();
  const humanSlots = state.slots.filter((slot) => slot.kind === "MasterPassword" || slot.kind === "Fido2HmacSecret");
  for (const slot of humanSlots) {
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
  const select = byId("modal-human-slot");
  const option = select.selectedOptions[0];
  const needsPassword = !option || option.dataset.kind === "MasterPassword";
  setVisible("modal-password-wrap", needsPassword);
}

function humanProof() {
  const select = byId("modal-human-slot");
  const option = select.selectedOptions[0];
  if (!option) throw new Error("No human credential is enrolled.");
  return {
    slot_id: Number(option.value),
    secret: option.dataset.kind === "MasterPassword" ? byId("modal-password").value : null,
  };
}

function openModal(action) {
  clearMessages();
  state.modalAction = action;
  const titles = {
    "new-repository": "Create a repository",
    "new-snapshot": "Create a snapshot",
    "add-biometric": "Add this device",
    "add-yubikey": "Add a security key",
    "add-recovery": "Create an offline recovery kit",
    "rotate-password": "Change the master password",
    "recovery-unlock": "Use an offline recovery kit",
  };
  byId("modal-title").textContent = titles[action];
  const descriptions = {
    "new-repository": "Choose an empty, private destination. Your cloud provider never receives the master key.",
    "new-snapshot": "Choose a folder to back up. Dolmen encrypts its files into your active repository.",
  };
  byId("modal-description").textContent = descriptions[action] || "Review this action, then confirm with a human credential.";
  byId("modal-path-label").textContent = action === "new-snapshot" ? "Folder to back up" : "Repository folder";
  byId("modal-path").placeholder = action === "new-snapshot" ? "Choose a folder containing your files" : "Choose an empty repository folder";
  setVisible("modal-path-wrap", ["new-repository", "new-snapshot"].includes(action));
  setVisible("modal-profile-wrap", action === "new-repository");
  setVisible("modal-label-wrap", ["add-biometric", "add-yubikey"].includes(action));
  setVisible("modal-new-password-wrap", ["new-repository", "rotate-password"].includes(action));
  setVisible("modal-human-wrap", !["new-repository", "new-snapshot", "recovery-unlock"].includes(action));
  setVisible("modal-password-wrap", !["new-repository", "new-snapshot"].includes(action));
  byId("modal-path").value = "";
  byId("modal-label").value = action === "add-yubikey" ? "Backup security key" : "This device";
  byId("modal-password").value = "";
  byId("modal-new-password").value = "";
  byId("modal-submit").textContent = action === "new-snapshot" ? "Create snapshot" : "Continue";
  populateHumanSlots();
  setVisible("modal-backdrop", true);
  window.setTimeout(() => {
    const target = ["new-repository", "new-snapshot"].includes(action) ? byId("modal-path") : byId("modal-password");
    target.focus();
  }, 0);
}

function closeModal() {
  setVisible("modal-backdrop", false);
  state.modalAction = null;
  for (const input of document.querySelectorAll(".secret-input")) input.value = "";
}

async function submitModal() {
  const action = state.modalAction;
  if (!action) return;
  byId("modal-submit").disabled = true;
  if (action === "new-snapshot") byId("modal-submit").textContent = "Creating snapshot…";
  let createdSnapshotId = null;
  try {
    if (action === "new-repository") {
      const repository = byId("modal-path").value.trim();
      if (!repository) throw new Error("Choose a folder for the new repository.");
      await invoke("initialize_repository", {
        repository,
        profile: byId("modal-profile").value,
        cipher: "Aes256Gcm",
        password: byId("modal-new-password").value,
      });
      state.pendingRepository = "";
    } else if (action === "new-snapshot") {
      const source = byId("modal-path").value.trim();
      if (!source) throw new Error("Choose a folder to back up.");
      const report = await invoke("create_snapshot", { sources: [source], tags: [] });
      createdSnapshotId = report.summary.id;
    } else if (action === "add-biometric") {
      await invoke("enroll_biometric", { label: byId("modal-label").value, human: humanProof() });
    } else if (action === "add-yubikey") {
      await invoke("enroll_yubikey", { label: byId("modal-label").value, requirePin: false, human: humanProof() });
    } else if (action === "add-recovery") {
      const output = await invoke("choose_recovery_path");
      if (!output) return;
      await invoke("enroll_recovery", { output, human: humanProof() });
    } else if (action === "rotate-password") {
      const master = state.slots.find((slot) => slot.kind === "MasterPassword");
      if (!master) throw new Error("No master password slot is enrolled.");
      await invoke("rotate_password", { slotId: master.id, newPassword: byId("modal-new-password").value, advanceEpoch: false, human: humanProof() });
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

async function startStream() {
  const path = byId("media-file").value;
  if (!state.selectedSnapshotId || !path) return;
  const stream = await invoke("start_stream", { snapshotId: state.selectedSnapshotId, virtualPath: path });
  await invoke("open_media", { url: stream.url });
  showToast("Media opened in your player. Locking revokes the local link.");
}

async function restoreSnapshot() {
  if (!state.selectedSnapshotId) return;
  const target = await invoke("choose_folder", { title: "Choose an empty restore destination" });
  if (!target) return;
  const files = await invoke("restore_snapshot", { snapshotId: state.selectedSnapshotId, target });
  showToast(`Restored ${files} files securely.`);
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
  byId("add-biometric").addEventListener("click", () => openModal("add-biometric"));
  byId("add-yubikey").addEventListener("click", () => openModal("add-yubikey"));
  byId("add-recovery").addEventListener("click", () => openModal("add-recovery"));
  byId("rotate-password").addEventListener("click", () => openModal("rotate-password"));
  byId("recovery-unlock").addEventListener("click", () => openModal("recovery-unlock"));
  byId("biometric-unlock").addEventListener("click", () => unlock("Biometric").catch(showError));
  byId("choose-unlock-repository").addEventListener("click", () => chooseExistingRepository().catch(showError));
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
  byId("modal-close").addEventListener("click", closeModal);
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
  byId("start-stream").addEventListener("click", () => startStream().catch(showError));
  byId("restore-snapshot").addEventListener("click", () => restoreSnapshot().catch(showError));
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
  });
}

async function initialize() {
  bindEvents();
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
