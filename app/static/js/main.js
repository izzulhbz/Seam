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

  // original-vs-stego playback: the browser already holds the file that was
  // uploaded, so this needs no extra request - just an object URL for it,
  // next to the stego file the server just produced.
  function playbackHtml(form, data) {
    if (!data.ok || !data.download_url || !form.dataset.endpoint.endsWith("/audio/protect")) return "";
    const input = $('input[name="cover"]', form);
    const file = input && input.files[0];
    if (!file) return "";
    const originalUrl = URL.createObjectURL(file);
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

      if (steps) resetSteps(steps);
      button.disabled = true;
      button.textContent = "Working\u2026";

      try {
        const res = await fetch(form.dataset.endpoint, { method: "POST", body: new FormData(form) });
        const data = await res.json();
        if (steps) applySteps(steps, data.steps);
        renderResult(result, data, playbackHtml(form, data));
      } catch (err) {
        renderResult(result, { reason: "The server did not respond. Check the Flask console." });
      } finally {
        button.disabled = false;
        button.textContent = original;
      }
    });
  });
})();
