(() => {
  "use strict";

  // Turns one /api/recon response into plain text for the page and the summary.
  // No DOM access here, so tests/test_report.py can run this file in Node.

  const WORDS = ["None", "One", "Two", "Three", "Four", "Five", "Six"];
  const NO_VALUE = new Set(["", "N/A", "Unknown", "Unavailable", "Lookup unavailable"]);

  const HEADER_HELP = {
    "Strict-Transport-Security": {
      why: "This header tells browsers to use only HTTPS for this site.",
      action: "Add it once every page works over HTTPS. Browsers remember it for the time given.",
      code: "Strict-Transport-Security: max-age=31536000",
      weak: "The max-age value is shorter than 180 days."
    },
    "Content-Security-Policy": {
      why: "This header limits where the browser can load scripts and other content from. It reduces the effect of cross site scripting if the site has such a flaw.",
      action: "Start with this policy and adjust it to your site. It can block inline scripts and content from other domains, so test it in report only mode before enforcing it.",
      code: "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'",
      weak: "The policy allows a wildcard source or unsafe-inline, which makes it less effective.",
      weakAction: "Replace the wildcard with the domains you use, and replace unsafe-inline with nonces or hashes.",
      weakCode: ""
    },
    "X-Frame-Options": {
      why: "This header stops other sites from showing your pages inside a frame, a method used in clickjacking.",
      action: "Add the header. Use SAMEORIGIN instead if your own site frames its pages.",
      code: "X-Frame-Options: DENY",
      weak: "The value is not one that current browsers support."
    },
    "X-Content-Type-Options": {
      why: "This header stops browsers from guessing a file type that differs from the one your server sent.",
      action: "Add the header, and check that your server sends the correct type for scripts and styles.",
      code: "X-Content-Type-Options: nosniff",
      weak: "The value is not nosniff, so browsers ignore it."
    },
    "Referrer-Policy": {
      why: "This header controls how much of a page address is sent to other sites when someone follows a link.",
      action: "Add the header. Use no-referrer if your page addresses contain private details.",
      code: "Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
      why: "This header controls which browser features the page and its embedded frames can use.",
      action: "Add the header, leaving out any feature your site needs.",
      code: "Permissions-Policy: camera=(), microphone=(), geolocation=()"
    }
  };

  const list = (value) => (Array.isArray(value) ? value : []);
  const known = (value) => (value === null || value === undefined || NO_VALUE.has(String(value)) ? "" : String(value));

  function joinNames(names) {
    if (names.length < 2) return names.join("");
    return names.slice(0, -1).join(", ") + " and " + names[names.length - 1];
  }

  function failedModules(data) {
    return new Set(list(data.partial_errors));
  }

  // A full score is "set", a present header that loses points is "weak".
  function headerRows(web) {
    return list(web && web.headers)
      .map((item) => {
        const points = Number(item.points) || 0;
        const max = Number(item.max_points) || 0;
        const state = !item.present ? "missing" : (points < max ? "weak" : "set");
        return { name: String(item.header || item.label || ""), value: item.value || "", points, max, state };
      })
      .sort((a, b) => (b.max - b.points) - (a.max - a.points));
  }

  function headerFinding(row, rows) {
    const help = HEADER_HELP[row.name];
    if (!help) return null;
    const weak = row.state === "weak";
    const finding = {
      id: "header " + row.name,
      tone: weak ? "warn" : "fail",
      status: weak ? "Weak" : "Missing",
      title: row.name,
      points: weak ? (row.max - row.points) + " of " + row.max + " points" : row.max + " points",
      why: weak && help.weak ? help.weak : help.why,
      action: weak && help.weakAction ? help.weakAction : help.action,
      code: weak && help.weakCode !== undefined ? help.weakCode : help.code
    };
    if (row.name === "X-Frame-Options" && !weak) {
      const csp = rows.find((item) => item.name === "Content-Security-Policy");
      if (csp && /frame-ancestors/i.test(csp.value)) {
        finding.tone = "warn";
        finding.why = "The Content-Security-Policy already has frame-ancestors, which current browsers use instead. The score does not count it.";
        finding.action = "Add the header only if you support older browsers.";
      }
    }
    return finding;
  }

  function daysText(days) {
    if (days < 0) return "Expired";
    if (days === 0) return "Less than 1 day left";
    return days + (days === 1 ? " day left" : " days left");
  }

  function versionFix(header, value) {
    if (header === "Server" && /^nginx\//i.test(value)) {
      return { action: "Turn off version details in the nginx configuration.", code: "server_tokens off;" };
    }
    if (header === "Server" && /^apache\//i.test(value)) {
      return { action: "Turn off version details in the Apache configuration.", code: "ServerTokens Prod" };
    }
    if (header === "X-Powered-By" && /^php\//i.test(value)) {
      return { action: "Turn the header off in php.ini.", code: "expose_php = Off" };
    }
    if (header === "X-AspNet-Version") {
      return { action: "Turn the header off in web.config.", code: '<httpRuntime enableVersionHeader="false" />' };
    }
    return { action: "Turn off version details in the server configuration.", code: "" };
  }

  // Keep the owner's own record, such as report addresses, and change only the policy.
  function enforcedDmarc(record, inherited) {
    if (!record) return "v=DMARC1; p=quarantine";
    const tag = inherited && /;\s*sp\s*=/i.test(record) ? "sp" : "p";
    return record.replace(new RegExp("(;\\s*" + tag + "\\s*=\\s*)[^;\\s]+", "i"), "$1quarantine");
  }

  function mailFindings(data) {
    const dns = data.dns || {};
    const posture = dns.posture || {};
    const records = dns.records || {};
    const host = (data.target && data.target.host) || "";
    const items = [];

    const policy = String(posture.dmarc_policy || "").toLowerCase();
    const domain = posture.dmarc_domain || host;
    const inherited = Boolean(posture.dmarc_domain) && posture.dmarc_domain !== host;
    if (policy === "missing") {
      items.push({
        id: "dmarc",
        tone: "warn",
        status: "Missing",
        title: "DMARC record",
        why: "A DMARC record tells receivers what to do with mail that claims to be from this domain and fails its checks.",
        action: "Publish this TXT record at _dmarc on your main domain, with your own address in it. Subdomains use it too. Move to quarantine once the reports look right.",
        code: "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
      });
    } else if (policy && !["quarantine", "reject", "unavailable", "n/a"].includes(policy)) {
      const record = list(records.DMARC).find((item) => /^\s*v=dmarc1/i.test(item));
      items.push({
        id: "dmarc",
        tone: "warn",
        status: "Not enforced",
        title: policy === "none" ? "DMARC policy is set to none" : "DMARC policy is not valid",
        why: (inherited ? "This host uses the record from " + domain + ". " : "")
          + "The record does not ask receivers to quarantine or reject mail that fails DMARC.",
        action: "Review your DMARC reports, then change the policy to quarantine.",
        code: enforcedDmarc(record, inherited)
      });
    }

    const spf = String(posture.spf_status || "").toLowerCase();
    if (posture.spf_configured === false && spf.startsWith("missing")) {
      const sendsMail = list(records.MX).length > 0;
      items.push({
        id: "spf",
        tone: "warn",
        status: "Missing",
        title: "SPF record",
        why: "An SPF record lists the servers that may send mail for this name.",
        action: sendsMail
          ? "Publish the SPF record that your mail provider gives in its setup guide."
          : "If this name never sends mail, publish this TXT record.",
        code: sendsMail ? "" : "v=spf1 -all"
      });
    } else if (posture.spf_configured === false && (spf.startsWith("insecure") || spf.startsWith("neutral"))) {
      const open = spf.startsWith("insecure");
      items.push({
        id: "spf",
        tone: open ? "fail" : "warn",
        status: open ? "Allows any sender" : "Neutral",
        title: "SPF record",
        why: open
          ? "The record ends in +all, so mail from any server passes SPF for this domain."
          : "The record ends in ?all, so it makes no statement about servers that are not listed.",
        action: "List your mail servers, then end the record with ~all or -all.",
        code: ""
      });
    }
    return items;
  }

  function collectFindings(data) {
    const web = data.web || {};
    const tls = web.tls || {};
    const ports = data.ports || {};
    const items = [];

    if (web.reachable && web.https_active === false) {
      items.push({
        id: "https",
        tone: "fail",
        status: "Not available",
        title: "HTTPS",
        why: "The site answered over HTTP only. Others on the same network can read or change what is sent.",
        action: "Install a certificate, then redirect HTTP to HTTPS.",
        code: ""
      });
    }

    if (tls.available && !tls.verified) {
      items.push({
        id: "certificate",
        tone: "fail",
        status: "Not verified",
        title: "Certificate",
        why: "The certificate check reported: " + (tls.verify_error || "unknown error") + ".",
        action: "Install a certificate from a public authority that covers this host name, with any intermediate certificates.",
        code: ""
      });
    }

    if (web.redirect && web.redirect.ssrf_target_blocked) {
      items.push({
        id: "redirect",
        tone: "fail",
        status: "Restricted",
        title: "Redirect address",
        why: "The site redirects to " + web.redirect.location + ", which is not a public address NetRecon can check.",
        action: "Change the redirect to a public address.",
        code: ""
      });
    }

    const open = list(ports.open_ports).map((port) => ({
      id: "port " + port.port,
      risk: String(port.risk || "info").toLowerCase(),
      status: "Open",
      title: (port.service || "Service") + " on port " + port.port,
      why: (port.note || "The port accepted a connection") + "." + (port.banner ? " The service replied: " + port.banner : ""),
      action: "Close the port or limit it to known addresses, unless it needs to be public.",
      code: ""
    }));
    if (ports.status === "completed") {
      open.filter((item) => item.risk === "high").forEach((item) => items.push({ ...item, tone: "fail" }));
    }

    const rows = headerRows(web);
    rows.filter((row) => row.state !== "set").forEach((row) => {
      const finding = headerFinding(row, rows);
      if (finding) items.push(finding);
    });

    if (tls.available && tls.verified && typeof tls.days_remaining === "number" && tls.days_remaining <= 30) {
      items.push({
        id: "certificate",
        tone: tls.days_remaining <= 7 ? "fail" : "warn",
        status: daysText(tls.days_remaining),
        title: "Certificate expires soon",
        why: "Browsers show a warning when a certificate has expired.",
        action: "Renew it, or confirm that automatic renewal is working.",
        code: ""
      });
    }

    items.push(...mailFindings(data));

    if (ports.status === "completed") {
      open.filter((item) => item.risk === "warn" || item.risk === "medium")
        .forEach((item) => items.push({ ...item, tone: "warn" }));
    }

    // Via carries an HTTP version such as "1.1 varnish", not a software version.
    list(web.disclosures).forEach((item) => {
      if (item.header === "Via" || !/\d+\.\d+/.test(item.value || "")) return;
      items.push({
        id: "disclosure " + item.header,
        tone: "warn",
        status: "Version shown",
        title: item.header + " header",
        why: "The header reports " + item.value + ". This does not mean the server is vulnerable.",
        ...versionFix(item.header, item.value)
      });
    });

    return items
      .map((item) => ({ ...item, points: item.points || "Not scored" }))
      .sort((a, b) => (a.tone === "fail" ? 0 : 1) - (b.tone === "fail" ? 0 : 1));
  }

  function gradeSummary(data) {
    const web = data.web || {};
    const failed = failedModules(data);
    if (!web.reachable) {
      return {
        grade: "",
        title: "No header grade",
        text: failed.has("web")
          ? "The header check did not finish."
          : "The site did not answer on port 443 or port 80, so its headers could not be read."
      };
    }

    const rows = headerRows(web);
    const names = (state) => rows.filter((row) => row.state === state).map((row) => row.name);
    const set = names("set");
    const weak = names("weak");
    const missing = names("missing");
    const count = WORDS[set.length] || String(set.length);
    const total = (WORDS[rows.length] || String(rows.length)).toLowerCase();
    const parts = [
      set.length === rows.length
        ? "All " + total + " security headers are set."
        : count + " of " + total + " security headers " + (set.length === 1 ? "is" : "are") + " set."
    ];
    if (missing.length === rows.length) parts[0] = "No security headers are set.";
    else if (missing.length) parts.push(joinNames(missing) + (missing.length === 1 ? " is" : " are") + " missing.");
    if (weak.length) parts.push(joinNames(weak) + (weak.length === 1 ? " is" : " are") + " set with a weak value.");
    if (web.https_active === false) parts.push("The grade is F because the site does not use HTTPS.");
    else if (web.tls && !web.tls.verified && Number(web.score) >= 60) {
      parts.push("The grade is limited to C because the certificate could not be verified.");
    }
    if (web.redirect && web.redirect.location && !web.redirect.ssrf_target_blocked) {
      parts.push("The site redirects to " + web.redirect.location + ". NetRecon graded the redirect response and did not follow it.");
    }
    return {
      grade: known(web.grade),
      title: "Header grade, " + (Number(web.score) || 0) + " out of 100",
      text: parts.join(" ")
    };
  }

  function locationSummary(data) {
    const geo = data.geo || {};
    const hasNumber = (value) => value !== null && value !== undefined && value !== "" && Number.isFinite(Number(value));
    const place = joinPlace(geo);
    const located = Boolean(place) && hasNumber(geo.latitude) && hasNumber(geo.longitude)
      && Math.abs(Number(geo.latitude)) <= 90 && Math.abs(Number(geo.longitude)) <= 180;
    const target = data.target || {};
    return {
      place: place || "Location not available",
      note: place ? "Approximate location" : "",
      network: [target.primary_ip, known(geo.asn)].filter(Boolean).join(", "),
      label: known(geo.city) || known(geo.country),
      lat: located ? Number(geo.latitude) : null,
      lon: located ? Number(geo.longitude) : null
    };
  }

  function joinPlace(geo) {
    return [known(geo.city), known(geo.country)].filter(Boolean).join(", ");
  }

  function formatDate(value, withTime) {
    const parsed = new Date(value);
    if (!value || Number.isNaN(parsed.getTime())) return "";
    const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric" }).format(parsed);
    if (!withTime) return day;
    const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(parsed);
    return day + " at " + time;
  }

  function expiryText(tls) {
    if (typeof tls.days_remaining !== "number") return "Not available";
    const date = formatDate(tls.expires_on, false);
    const days = tls.days_remaining;
    const when = days < 0 ? "expired" : (days === 0 ? "in less than 1 day" : "in " + days + (days === 1 ? " day" : " days"));
    return date ? date + ", " + when : when;
  }

  function tlsRows(data) {
    const web = data.web || {};
    const tls = web.tls || {};
    if (failedModules(data).has("web")) return [{ key: "Status", value: "The check did not finish" }];
    if (!tls.available) return [{ key: "Status", value: "No answer over HTTPS", tone: web.reachable ? "fail" : "" }];
    const rows = [
      { key: "Protocol", value: known(tls.protocol).replace(/^TLSv/, "TLS ") || "Not available" },
      { key: "Certificate", value: tls.verified ? "Verified" : "Not verified", tone: tls.verified ? "pass" : "fail" }
    ];
    if (tls.verified) {
      const days = tls.days_remaining;
      rows.push({ key: "Issuer", value: known(tls.issuer) || "Not available" });
      rows.push({
        key: "Expires",
        value: expiryText(tls),
        tone: typeof days !== "number" || days > 30 ? "" : (days <= 7 ? "fail" : "warn")
      });
    }
    return rows;
  }

  function firstOf(values) {
    if (!values.length) return "None";
    return values.length === 1 ? values[0] : values[0] + " and " + (values.length - 1) + " more";
  }

  function spfText(status) {
    const lower = String(status || "").toLowerCase();
    if (lower.startsWith("strict")) return { value: "Set, hard fail", tone: "pass" };
    if (lower.startsWith("soft")) return { value: "Set, soft fail" };
    if (lower.startsWith("neutral")) return { value: "Set, neutral", tone: "warn" };
    if (lower.startsWith("insecure")) return { value: "Set, allows any sender", tone: "fail" };
    if (lower.startsWith("missing")) return { value: "Missing", tone: "warn" };
    if (lower === "configured") return { value: "Set" };
    return { value: "Lookup failed" };
  }

  function dmarcText(posture, host) {
    const policy = String(posture.dmarc_policy || "").toLowerCase();
    if (policy === "missing") return { value: "Missing", tone: "warn" };
    if (!policy || policy === "unavailable") return { value: "Lookup failed" };
    const from = posture.dmarc_domain && posture.dmarc_domain !== host ? ", from " + posture.dmarc_domain : "";
    if (policy === "quarantine" || policy === "reject") return { value: "Set, " + policy + from, tone: "pass" };
    return { value: "Set, not enforced" + from, tone: "warn" };
  }

  function dnsRows(data) {
    const target = data.target || {};
    const dns = data.dns || {};
    const records = dns.records || {};
    const posture = dns.posture || {};
    if (failedModules(data).has("dns")) return [{ key: "Status", value: "The check did not finish" }];
    if (target.is_ip) {
      return [
        { key: "PTR", value: firstOf(list(dns.ptr)) },
        { key: "Mail", value: "Not checked for IP addresses" }
      ];
    }
    const v4 = list(records.A);
    return [
      v4.length ? { key: "A", value: firstOf(v4) } : { key: "AAAA", value: firstOf(list(records.AAAA)) },
      { key: "MX", value: firstOf(list(records.MX).map((item) => String(item).split(/\s+/).pop() || ".")) },
      { key: "SPF", ...spfText(posture.spf_status) },
      { key: "DMARC", ...dmarcText(posture, target.host) }
    ];
  }

  function portRows(data) {
    const ports = data.ports || {};
    if (ports.status === "completed") {
      const open = list(ports.open_ports);
      const count = (Number(ports.scanned_count) || 0) + " common ports checked.";
      if (!open.length) return { title: "None found", note: count, rows: [] };
      return {
        title: "",
        note: count,
        rows: open.map((port) => ({
          key: String(port.port),
          value: port.service || "Unknown",
          tone: port.risk === "high" ? "fail" : (port.risk === "warn" ? "warn" : "")
        }))
      };
    }
    if (ports.status === "scope_required") return { title: "Not checked", note: "This host is not on the allowlist.", rows: [] };
    if (ports.status === "disabled") return { title: "Not checked", note: "Port checks are turned off on this server.", rows: [] };
    return { title: "Not available", note: "The check did not finish.", rows: [] };
  }

  function detailRows(data) {
    const target = data.target || {};
    const geo = data.geo || {};
    const web = data.web || {};
    const tls = web.tls || {};
    const dns = data.dns || {};
    const posture = dns.posture || {};
    const ports = data.ports || {};
    const rows = [
      ["IP addresses", list(target.all_ips).join(", ")],
      ["Reverse DNS", list(dns.ptr).join(", ")],
      ["Network owner", known(geo.org)],
      ["Internet provider", known(geo.isp) === known(geo.org) ? "" : known(geo.isp)],
      ["Edge network", ports.edge_cdn ? known(ports.edge_provider) : ""],
      ["Region", known(geo.region)],
      ["Time zone", joinPlace(geo) ? known(geo.timezone) : ""],
      ["DNS provider", target.is_ip ? "" : known(posture.dns_provider)],
      ["Mail provider", target.is_ip ? "" : known(posture.mail_provider)],
      ["HTTP status", web.reachable ? known(web.status_code) : ""],
      ["Redirects to", web.redirect ? known(web.redirect.location) : ""],
      ["Cipher", known(tls.cipher)],
      ["Certificate names", tls.verified ? list(tls.sans).join(", ") + (tls.san_count > list(tls.sans).length ? " and " + (tls.san_count - list(tls.sans).length) + " more" : "") : ""]
    ];
    list(web.disclosures).forEach((item) => rows.push([item.header + " header", known(item.value)]));
    return rows.filter((row) => row[1]).map(([key, value]) => ({ key, value }));
  }

  function recordRows(data) {
    const records = (data.dns && data.dns.records) || {};
    return Object.keys(records)
      .map((key) => ({ key, values: list(records[key]).map(String).filter(Boolean) }))
      .filter((row) => row.values.length);
  }

  function partialNotice(data) {
    const labels = { geo: "hosting location", dns: "DNS and mail", web: "headers and certificate", ports: "open ports" };
    const names = Array.from(failedModules(data)).map((key) => labels[key] || key);
    return names.length ? "Some checks did not finish: " + joinNames(names) + "." : "";
  }

  function noFindingsText(data) {
    const complete = !failedModules(data).size && Boolean(data.web && data.web.reachable);
    return complete ? "These checks found nothing to fix." : "No findings from the checks that finished.";
  }

  function buildSummaryText(data) {
    const target = data.target || {};
    const grade = gradeSummary(data);
    const place = locationSummary(data);
    const notice = partialNotice(data);
    const lines = [
      "NetRecon check of " + (target.host || "unknown host"),
      "Checked " + (formatDate(data.scanned_at, true) || "at an unknown time"),
      ""
    ];
    if (notice) lines.push(notice, "");
    lines.push(
      grade.title + (grade.grade ? ", grade " + grade.grade : ""),
      grade.text,
      "",
      "Hosting: " + place.place + (place.note ? " (approximate)" : "") + (place.network ? ", " + place.network : "")
    );
    tlsRows(data).forEach((row) => lines.push("TLS " + row.key.toLowerCase() + ": " + row.value));
    dnsRows(data).forEach((row) => lines.push(row.key + ": " + row.value));
    const ports = portRows(data);
    lines.push("Open ports: " + (ports.rows.length
      ? ports.rows.map((row) => row.key + " " + row.value).join(", ")
      : ports.title + ". " + ports.note));
    lines.push("", "Findings");
    const findings = collectFindings(data);
    if (!findings.length) lines.push(noFindingsText(data));
    findings.forEach((item) => lines.push(item.title + ": " + item.status + ". " + item.action + (item.code ? "\n    " + item.code : "")));
    return lines.join("\n");
  }

  window.NetReconReport = {
    headerRows,
    collectFindings,
    gradeSummary,
    locationSummary,
    tlsRows,
    dnsRows,
    portRows,
    detailRows,
    recordRows,
    partialNotice,
    noFindingsText,
    formatDate,
    buildSummaryText
  };
})();
