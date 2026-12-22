(() => {
  "use strict";

  // Draws a report into the page. Every value goes in through textContent, never as markup.

  const Report = window.NetReconReport;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const ICONS = {
    fail: "M8 1.75a6.25 6.25 0 1 0 0 12.5a6.25 6.25 0 1 0 0-12.5M5.9 5.9l4.2 4.2M10.1 5.9l-4.2 4.2",
    warn: "M8 2.25L14.5 13.5H1.5ZM8 6.5v3M8 11.4v.1",
    chevron: "M4 6l4 4 4-4"
  };

  const $ = (selector) => document.querySelector(selector);

  function makeEl(tag, className, value) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (value !== undefined && value !== null) el.textContent = String(value);
    return el;
  }

  function icon(name) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("class", "icon icon-" + name);
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", ICONS[name]);
    svg.appendChild(path);
    return svg;
  }

  // Wire a button to the panel it opens. Works for markup in the page and for new rows.
  function setOpen(button, panel, open) {
    button.setAttribute("aria-expanded", String(open));
    panel.hidden = !open;
  }

  function wireToggle(button, panel, onChange) {
    button.addEventListener("click", () => {
      const open = button.getAttribute("aria-expanded") !== "true";
      setOpen(button, panel, open);
      if (onChange) onChange(open);
    });
  }

  async function copyCode(button, code) {
    let done = false;
    try {
      await navigator.clipboard.writeText(code.textContent);
      done = true;
    } catch (_error) {
      // No clipboard access: select the text so the person can copy it by hand.
      window.getSelection().selectAllChildren(code);
    }
    button.textContent = done ? "Copied" : "Selected";
    window.setTimeout(() => { button.textContent = "Copy"; }, 2000);
  }

  function findingRow(finding, index) {
    const row = makeEl("li", "finding");
    const panelId = "finding-" + index;

    const heading = makeEl("h3", "finding-heading");
    const button = makeEl("button", "row-button");
    button.type = "button";
    button.setAttribute("aria-controls", panelId);
    const main = makeEl("span", "finding-main");
    const status = makeEl("span", "finding-status tone-" + finding.tone);
    status.append(icon(finding.tone), finding.status);
    main.append(status, makeEl("span", "finding-title", finding.title));
    button.append(main, makeEl("span", "finding-points", finding.points), icon("chevron"));
    heading.appendChild(button);

    const panel = makeEl("div", "finding-panel");
    panel.id = panelId;
    panel.append(makeEl("p", "muted", finding.why), makeEl("p", "", finding.action));
    if (finding.code) {
      const box = makeEl("div", "code-box");
      const code = makeEl("code", "", finding.code);
      const copy = makeEl("button", "text-button", "Copy");
      copy.type = "button";
      copy.setAttribute("aria-label", "Copy suggested value for " + finding.title);
      copy.addEventListener("click", () => copyCode(copy, code));
      box.append(code, copy);
      panel.appendChild(box);
    }

    setOpen(button, panel, index === 0);
    wireToggle(button, panel);
    row.append(heading, panel);
    return row;
  }

  function renderFindings(data) {
    const findings = Report.collectFindings(data);
    $("#findingList").replaceChildren(...findings.map(findingRow));
    $("#findingNone").textContent = Report.noFindingsText(data);
    $("#findingNone").hidden = findings.length > 0;
  }

  function renderHeaders(data) {
    const rows = Report.headerRows(data.web);
    const section = $("#headerSection");
    section.hidden = !rows.length;
    if (!rows.length) return;

    const labels = { set: ["Set", "pass"], weak: ["Weak", "warn"], missing: ["Missing", "fail"] };
    $("#headerRows").replaceChildren(...rows.map((row) => {
      const tr = makeEl("tr");
      const name = makeEl("th", "", row.name);
      name.scope = "row";
      if (row.value) name.appendChild(makeEl("span", "header-value", row.value));
      const [label, tone] = labels[row.state];
      tr.append(name, makeEl("td", "tone-" + tone, label), makeEl("td", "", row.points + " of " + row.max));
      return tr;
    }));
    const set = rows.filter((row) => row.state === "set").length;
    const button = $("#headerToggle");
    button.dataset.closed = set + " of " + rows.length + " set, show all";
    setHeadersOpen(false);
  }

  function setHeadersOpen(open) {
    const button = $("#headerToggle");
    setOpen(button, $("#headerTable"), open);
    $("#headerToggleText").textContent = open ? "Hide list" : button.dataset.closed;
  }

  function fillRows(container, rows) {
    container.replaceChildren(...rows.map((row) => {
      const line = makeEl("div");
      const value = makeEl("dd", row.tone ? "tone-" + row.tone : "");
      if (row.values) row.values.forEach((item) => value.appendChild(makeEl("span", "record", item)));
      else value.textContent = row.value;
      line.append(makeEl("dt", "", row.key), value);
      return line;
    }));
  }

  function renderPorts(data) {
    const ports = Report.portRows(data);
    const title = $("#portTitle");
    title.textContent = ports.title;
    title.hidden = !ports.title;
    fillRows($("#portRows"), ports.rows);
    $("#portNote").textContent = ports.note;
  }

  function renderReport(data, globe) {
    const target = data.target || {};
    const grade = Report.gradeSummary(data);
    const place = Report.locationSummary(data);
    const notice = Report.partialNotice(data);
    const checked = Report.formatDate(data.scanned_at, true);

    $("#resultHost").textContent = target.host || "Results";
    $("#resultTime").textContent = checked ? "Checked " + checked : "";
    $("#partialText").textContent = notice;
    $("#partialNotice").hidden = !notice;

    $("#gradeLetter").textContent = grade.grade;
    $("#gradeLetter").hidden = !grade.grade;
    $("#gradeTitle").textContent = grade.title;
    $("#gradeText").textContent = grade.text;

    $("#placeName").textContent = place.place;
    $("#placeNote").textContent = place.note;
    $("#placeNetwork").textContent = place.network;
    if (globe) {
      if (place.lat === null) globe.clearTarget();
      else globe.plotTarget({ lat: place.lat, lon: place.lon, label: place.label });
    }

    renderFindings(data);
    renderHeaders(data);
    fillRows($("#tlsRows"), Report.tlsRows(data));
    fillRows($("#dnsRows"), Report.dnsRows(data));
    renderPorts(data);
    fillRows($("#detailRows"), Report.detailRows(data));

    const records = Report.recordRows(data);
    fillRows($("#recordRows"), records);
    $("#recordBlock").hidden = !records.length;
    $("#rawJson").textContent = JSON.stringify(data, null, 2);
    document.querySelectorAll(".more-toggle").forEach((button) => {
      setOpen(button, document.getElementById(button.getAttribute("aria-controls")), false);
    });
  }

  $("#headerToggle").addEventListener("click", (event) => {
    setHeadersOpen(event.currentTarget.getAttribute("aria-expanded") !== "true");
  });
  document.querySelectorAll(".more-toggle").forEach((button) => {
    wireToggle(button, document.getElementById(button.getAttribute("aria-controls")));
  });

  window.NetReconRender = { makeEl, renderReport };
})();
