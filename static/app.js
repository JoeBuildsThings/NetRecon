(() => {
  "use strict";

  const $ = (selector) => document.querySelector(selector);
  const { makeEl, renderReport } = window.NetReconRender;

  const HISTORY_KEY = "netrecon_recent_v4";
  const MAX_HISTORY = 6;
  const VIEWS = ["start", "checking", "failed", "results"];

  const startForm = $("#startForm");
  const headerForm = $("#headerForm");
  const forms = [startForm, headerForm];
  const canvas = $("#geoGlobe");
  const globe = window.NetReconGlobe ? window.NetReconGlobe.createGlobe(canvas) : null;

  let latestData = null;
  let latestTarget = "";
  let busy = false;

  function show(view) {
    VIEWS.forEach((name) => { $("#" + name + "View").hidden = name !== view; });
    const started = view !== "start";
    headerForm.hidden = !started;
    $("#siteNav").hidden = started;
    $("#siteFooter").hidden = !started;
  }

  // One globe for the whole page. It sits beside the form first, then in the results.
  function placeGlobe(slot, label) {
    if (canvas.parentElement !== slot) slot.appendChild(canvas);
    canvas.setAttribute("aria-label", label);
  }

  function setBusy(next) {
    busy = next;
    forms.forEach((form) => { form.querySelector("button").disabled = next; });
  }

  function setInputs(value) {
    forms.forEach((form) => { form.querySelector("input").value = value; });
  }

  function setFieldError(form, message) {
    const error = form.querySelector(".field-error");
    const input = form.querySelector("input");
    error.textContent = message;
    error.hidden = !message;
    if (message) {
      input.setAttribute("aria-invalid", "true");
      input.focus();
    } else {
      input.removeAttribute("aria-invalid");
    }
  }

  function loadHistory() {
    try {
      const value = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
      return Array.isArray(value)
        ? value.filter((item) => typeof item === "string" && item.trim()).slice(0, MAX_HISTORY)
        : [];
    } catch (_error) {
      return [];
    }
  }

  function saveHistory(host) {
    const next = [host].concat(loadHistory().filter((item) => item !== host)).slice(0, MAX_HISTORY);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    } catch (_error) {
      // Private browsing can refuse storage. The check itself still works.
    }
  }

  function renderHistory() {
    const items = loadHistory();
    $("#recentBlock").hidden = !items.length;
    $("#recentList").replaceChildren(...items.map((host) => {
      const button = makeEl("button", "text-button", host);
      button.type = "button";
      button.addEventListener("click", () => runCheck(host));
      const item = makeEl("li");
      item.appendChild(button);
      return item;
    }));
  }

  function showFailure(target, error) {
    $("#failedTitle").textContent = "Could not check " + target;
    $("#failedText").textContent = (error && error.message) || "Something went wrong. Try again.";
    show("failed");
    $("#failedTitle").focus();
  }

  function showResults(data, target) {
    latestData = data;
    const host = (data.target && data.target.host) || target;
    show("results");
    renderReport(data, globe);
    const place = window.NetReconReport.locationSummary(data);
    placeGlobe($("#resultGlobe"), place.lat === null ? "Globe, location not available" : "Globe with " + place.label + " marked");
    document.title = host + " | NetRecon";
    setInputs(host);
    saveHistory(host);
    window.scrollTo(0, 0);
    $("#resultHost").focus({ preventScroll: true });
  }

  async function runCheck(value, form) {
    if (busy) return;
    const target = String(value || "").trim();
    const source = form || startForm;
    forms.forEach((item) => setFieldError(item, ""));

    if (!target) {
      setFieldError(source, "Enter a domain, URL or public IP.");
      return;
    }
    if (target.length > 255 || /[\u0000-\u001f\u007f]/.test(target)) {
      setFieldError(source, "Enter a valid domain, URL or public IP.");
      return;
    }

    latestTarget = target;
    setInputs(target);
    setBusy(true);
    $("#checkingTitle").textContent = "Checking " + target;
    show("checking");
    window.scrollTo(0, 0);
    $("#checkingTitle").focus({ preventScroll: true });

    try {
      const data = await window.NetReconApi.runRecon(target);
      showResults(data, target);
    } catch (error) {
      showFailure(target, error);
    } finally {
      setBusy(false);
    }
  }

  function flashLabel(button, text) {
    const label = button.dataset.label || button.textContent;
    button.dataset.label = label;
    button.textContent = text;
    window.setTimeout(() => { button.textContent = label; }, 2000);
  }

  forms.forEach((form) => {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      runCheck(form.querySelector("input").value, form);
    });
  });
  $("#againBtn").addEventListener("click", () => runCheck(latestTarget));
  $("#retryBtn").addEventListener("click", () => runCheck(latestTarget));

  $("#copyBtn").addEventListener("click", async (event) => {
    if (!latestData) return;
    const button = event.currentTarget;
    try {
      await navigator.clipboard.writeText(window.NetReconReport.buildSummaryText(latestData));
      flashLabel(button, "Copied");
    } catch (_error) {
      flashLabel(button, "Copy not allowed");
    }
  });

  $("#exportBtn").addEventListener("click", () => {
    if (!latestData) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(latestData, null, 2)], { type: "application/json" }));
    const host = String((latestData.target && latestData.target.host) || "check").replace(/[^a-z0-9.]+/gi, "_");
    const anchor = makeEl("a");
    anchor.href = url;
    anchor.download = "netrecon_" + host + ".json";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  // The slash key moves to the search field, unless the person is already typing.
  document.addEventListener("keydown", (event) => {
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
    if (/^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName)) return;
    event.preventDefault();
    const input = (headerForm.hidden ? startForm : headerForm).querySelector("input");
    input.focus();
    input.select();
  });

  renderHistory();
})();
