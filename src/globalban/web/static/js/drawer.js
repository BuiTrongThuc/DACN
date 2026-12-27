export function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const drawer = document.getElementById("forensic-drawer");
const drawerBackdrop = document.getElementById("drawer-backdrop");
const drawerEyebrow = document.getElementById("drawer-eyebrow");
const drawerTitle = document.getElementById("drawer-title");
const drawerBody = document.getElementById("drawer-body");
const drawerFooter = document.getElementById("drawer-footer");

export function openDrawer({ eyebrow = "FORENSIC INSPECTOR", title = "Details", bodyHtml = "", footerHtml = "" }) {
  drawerEyebrow.textContent = eyebrow;
  drawerTitle.textContent = title;
  drawerBody.innerHTML = bodyHtml;
  if (footerHtml) {
    drawerFooter.innerHTML = footerHtml;
    drawerFooter.classList.remove("is-hidden");
  } else {
    drawerFooter.innerHTML = "";
    drawerFooter.classList.add("is-hidden");
  }
  drawerBackdrop.classList.remove("is-hidden");
  drawer.classList.remove("is-hidden");
}

export function closeDrawer() {
  drawerBackdrop.classList.add("is-hidden");
  drawer.classList.add("is-hidden");
}

document.getElementById("drawer-close-btn").addEventListener("click", closeDrawer);
drawerBackdrop.addEventListener("click", closeDrawer);

const modalBackdrop = document.getElementById("modal-backdrop");
const modalTitle = document.getElementById("modal-title");
const modalBody = document.getElementById("modal-body");
const modalFooter = document.getElementById("modal-footer");

export function openModal({ title = "", bodyHtml = "", footerHtml = "" }) {
  modalTitle.textContent = title;
  modalBody.innerHTML = bodyHtml;
  if (footerHtml) {
    modalFooter.innerHTML = footerHtml;
    modalFooter.classList.remove("is-hidden");
  } else {
    modalFooter.innerHTML = "";
    modalFooter.classList.add("is-hidden");
  }
  modalBackdrop.classList.remove("is-hidden");
}

export function closeModal() {
  modalBackdrop.classList.add("is-hidden");
}

document.getElementById("modal-close-btn").addEventListener("click", closeModal);
modalBackdrop.addEventListener("click", (e) => {
  if (e.target === modalBackdrop) closeModal();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeDrawer();
    closeModal();
  }
});

const toastStack = document.getElementById("toast-container");

export function showToast(message, tone = "info", durationMs = 3200) {
  while (toastStack.children.length >= 3) {
    toastStack.firstElementChild?.remove();
  }
  const el = document.createElement("div");
  el.className = `gb-toast is-${tone}`;
  el.textContent = message;
  toastStack.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, durationMs);
}
