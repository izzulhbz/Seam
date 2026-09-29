/* Seam - tabs, file drop zones, and form submission.

   Each form posts as multipart and expects JSON back:

     { ok, verdict, reason, download_url,
       steps: [ { id, status, detail }, ... ] }

   `id` matches a data-step attribute in the flow list beside the form, and
   `status` is one of done / failed / todo. Anything the server does not mention
   keeps the placeholder text it was rendered with. */

(function () {
  "use strict";

  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));

  // tabs
  $$(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      $$(".tab").forEach((t) => {
        const on = t === tab;
        t.setAttribute("aria-selected", String(on));
        $("#" + t.getAttribute("aria-controls")).hidden = !on;
      });
    });
  });

  // file drop zones - selecting a file completes step 1
  $$("[data-drop]").forEach((zone) => {
    const input = $("input[type=file]", zone);
    const name = $("[data-drop-name]", zone);
    const form = zone.closest("form");

    const show = () => {
      const file = input.files[0];
      name.textContent = file ? file.name : "";
      const step = form.dataset.steps && $(form.dataset.steps + ' [data-step="select"]');
      if (step) {
        step.classList.toggle("is-done", Boolean(file));
        $(".steps__detail", step).textContent = file ? file.name : "Waiting for a file.";
      }
    };

    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach((e) =>
      zone.addEventListener(e, (ev) => { ev.preventDefault(); zone.classList.add("is-over"); }));
    ["dragleave", "drop"].forEach((e) =>
      zone.addEventListener(e, (ev) => { ev.preventDefault(); zone.classList.remove("is-over"); }));
    zone.addEventListener("drop", (ev) => {
      if (ev.dataTransfer.files.length) { input.files = ev.dataTransfer.files; show(); }
    });
  });

  // passphrase visibility - swapping the input type is what unmasks it
  $$("[data-reveal]").forEach((eye) => {
    const input = $("input", eye.closest(".reveal"));

    eye.addEventListener("click", () => {
      const showing = input.type === "password";
      input.type = showing ? "text" : "password";
      eye.setAttribute("aria-pressed", String(showing));
      const label = showing ? "Hide passphrase" : "Show passphrase";
      eye.setAttribute("aria-label", label);
      eye.title = label;
    });
  });

  // the offset box only matters when the location is entered by hand
  $$("[data-mode]").forEach((select) => {
    const field = $("[data-offset-field]", select.closest("form"));
    const sync = () => { if (field) field.hidden = select.value !== "manual"; };
    select.addEventListener("change", sync);
    sync();
  });

  function escapeHtml(s) {
    return String(s).replace(/[&<>"]/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  }

  function resetSteps(list) {
    $$("li", list).forEach((li) => li.classList.remove("is-done", "is-failed", "is-todo"));
  }

  function applySteps(list, steps) {
    (steps || []).forEach((step) => {
      const li = $(`[data-step="${step.id}"]`, list);
      if (!li) return;
      li.classList.add("is-" + (step.status || "todo"));
      if (step.detail) $(".steps__detail", li).textContent = step.detail;
    });
  }

  // step 10: the verdict and its explanation
  function renderResult(target, data, extraHtml) {
    const label = (data.verdict || "").replace(/-/g, " ").replace(/^./, (c) => c.toUpperCase());
    let html = `<div class="verdict verdict--${escapeHtml(data.verdict || "cannot-verify")}">` +
               `<span class="verdict__label">${escapeHtml(label || "Result")}</span>` +
               `<span class="verdict__reason">${escapeHtml(data.reason || "")}</span></div>`;
    if (data.download_url) {
      html += `<a class="btn download" href="${escapeHtml(data.download_url)}" download>Download protected file</a>`;
    }
    if (extraHtml) html += extraHtml;
    target.innerHTML = html;
    target.hidden = false;
  }

  // The browser already holds the selected cover, so comparisons need no
  // second upload. Keep one object URL per form and release it before a later
  // submission replaces the preview.
  const previewUrls = new WeakMap();

  function releasePreviewUrl(form) {
    const url = previewUrls.get(form);
    if (url) URL.revokeObjectURL(url);
    previewUrls.delete(form);
  }

  function comparisonHtml(form, data) {
    if (!data.ok || !data.download_url) return "";

    const isAudioProtect = form.dataset.endpoint.endsWith("/audio/protect");
    const isImageProtect = form.dataset.endpoint.endsWith("/image/protect");
    if (!isAudioProtect && !isImageProtect) return "";

    const input = $('input[name="cover"]', form);
    const file = input && input.files[0];
    if (!file) return "";

    const originalUrl = URL.createObjectURL(file);
    previewUrls.set(form, originalUrl);

    if (isImageProtect) {
      const originalAlt = escapeHtml(`Original cover image: ${file.name}`);
      const stegoAlt = escapeHtml(`Protected stego image generated from ${file.name}`);
      return (
        `<div class="playback playback--images" aria-label="Original and stego image comparison">` +
        `<div class="playback__item"><b>Original</b><div class="playback__frame">` +
        `<img src="${escapeHtml(originalUrl)}" alt="${originalAlt}"></div></div>` +
        `<div class="playback__item"><b>Stego</b><div class="playback__frame">` +
        `<img src="${escapeHtml(data.download_url)}" alt="${stegoAlt}"></div></div>` +
        `</div>`
      );
    }

    return (
      `<div class="playback">` +
      `<div class="playback__item"><b>Original</b><audio controls src="${escapeHtml(originalUrl)}"></audio></div>` +
      `<div class="playback__item"><b>Stego</b><audio controls src="${escapeHtml(data.download_url)}"></audio></div>` +
      `</div>`
    );
  }

  $$("form[data-endpoint]").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const result = $(form.dataset.result);
      const steps = form.dataset.steps ? $(form.dataset.steps) : null;
      const button = $("button[type=submit]", form);
      const original = button.textContent;

      releasePreviewUrl(form);
      result.innerHTML = "";
      result.hidden = true;
      if (steps) resetSteps(steps);
      button.disabled = true;
      button.textContent = "Working\u2026";

      try {
        const res = await fetch(form.dataset.endpoint, { method: "POST", body: new FormData(form) });
        const data = await res.json();
        if (steps) applySteps(steps, data.steps);
        renderResult(result, data, comparisonHtml(form, data));
      } catch (err) {
        renderResult(result, { reason: "The server did not respond. Check the Flask console." });
      } finally {
        button.disabled = false;
        button.textContent = original;
      }
    });
  });
})();
