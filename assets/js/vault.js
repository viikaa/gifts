import { decryptVault, VaultError } from "./vault-crypto.js";

const form = document.querySelector("[data-vault-form]");

if (form) {
  initVault(form);
}

function initVault(vaultForm) {
  const gateView = document.querySelector('[data-vault-view="locked"]');
  const giftView = document.querySelector('[data-vault-view="unlocked"]');
  const image = document.querySelector("[data-vault-image]");
  const downloadLink = document.querySelector("[data-vault-download]");
  const status = document.querySelector("[data-vault-status]");
  const input = vaultForm.querySelector("#vault-password");
  const error = vaultForm.querySelector("[data-vault-error]");
  const submit = vaultForm.querySelector("[data-vault-submit]");
  const submitLabel = vaultForm.querySelector("[data-vault-submit-label]");
  const toggle = vaultForm.querySelector("[data-vault-toggle]");

  if (
    !gateView ||
    !giftView ||
    !image ||
    !downloadLink ||
    !status ||
    !input ||
    !error ||
    !submit ||
    !submitLabel ||
    !toggle
  ) {
    return;
  }

  let envelopePromise = null;
  let unlocked = false;
  let busy = false;

  function clearError() {
    error.hidden = true;
    error.textContent = "";
    input.removeAttribute("aria-invalid");
  }

  function showError(message) {
    error.textContent = message;
    error.hidden = false;
    input.setAttribute("aria-invalid", "true");
  }

  function setBusy(nextBusy) {
    busy = nextBusy;
    input.disabled = nextBusy;
    toggle.disabled = nextBusy;
    submit.disabled = nextBusy;
    submit.dataset.loading = nextBusy ? "true" : "false";
    submitLabel.textContent = nextBusy ? "Feloldás…" : "Feloldás";
    vaultForm.dataset.busy = nextBusy ? "true" : "false";
  }

  function loadEnvelope() {
    if (!envelopePromise) {
      envelopePromise = (async () => {
        let response;
        try {
          response = await fetch(vaultForm.dataset.vaultSrc, { cache: "no-store" });
        } catch {
          throw new VaultError("NETWORK", "A titkosított ajándék nem érhető el.");
        }

        if (!response.ok) {
          throw new VaultError("NETWORK", "A titkosított ajándék nem érhető el.");
        }

        try {
          return new Uint8Array(await response.arrayBuffer());
        } catch {
          throw new VaultError("NETWORK", "A titkosított ajándék nem olvasható.");
        }
      })().catch((failure) => {
        envelopePromise = null;
        throw failure;
      });
    }

    return envelopePromise;
  }

  function reveal(payload) {
    unlocked = true;

    const imageUrl = URL.createObjectURL(new Blob([payload.imageBytes], { type: payload.imageMime }));
    const pdfUrl = URL.createObjectURL(new Blob([payload.pdfBytes], { type: payload.pdfMime }));

    image.src = imageUrl;
    image.alt = payload.imageAlt;

    downloadLink.href = pdfUrl;
    downloadLink.download = payload.filename;
    downloadLink.type = payload.pdfMime;
    downloadLink.hidden = false;

    vaultForm.reset();
    gateView.hidden = true;
    giftView.hidden = false;
    document.title = giftView.dataset.unlockedTitle || document.title;
    status.textContent = "Az ajándék feloldva, a letöltési link elérhető.";
    window.scrollTo(0, 0);

    const heading = giftView.querySelector("#greeting-title");
    if (heading) heading.focus({ preventScroll: true });
  }

  vaultForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    if (busy || unlocked) return;

    const password = input.value;
    if (password.length === 0) {
      showError("Adjátok meg a jelszót!");
      input.focus();
      return;
    }

    clearError();
    setBusy(true);

    let payload;
    try {
      payload = await decryptVault(await loadEnvelope(), password);
    } catch (failure) {
      setBusy(false);

      if (failure instanceof VaultError && failure.code === "BAD_PASSWORD") {
        showError("Hoppá, ez a jelszó nem stimmel. Nézzétek meg még egyszer, és próbáljátok újra!");
        input.focus();
        input.select();
      } else if (failure instanceof VaultError && failure.code === "NETWORK") {
        showError("Nem sikerült betölteni az ajándékot. Nézzétek meg a kapcsolatot, és próbáljátok újra!");
        input.focus();
      } else {
        showError("Nem sikerült feloldani az ajándékot. Próbáljátok újra!");
        input.focus();
      }
      return;
    }

    setBusy(false);
    reveal(payload);
  });

  input.addEventListener("input", () => {
    if (!error.hidden) clearError();
  });

  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.setAttribute("aria-pressed", String(show));
    toggle.setAttribute("aria-label", show ? "Jelszó elrejtése" : "Jelszó megjelenítése");
    input.focus({ preventScroll: true });
  });
}
