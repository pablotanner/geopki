// GeoPKI admin dashboard, "Named records" tab (map version 3): lists the
// named records (released and pending), the accredited authorities, where a
// realm record is used, and adds, removes and releases records. Uses the
// helpers and the key of admin.js, which is loaded first.
//
// Record content comes from the authorities, so it is only ever put into the
// page as text, never as HTML.

const EXPIRING_DAYS = 30;

const named = {
  available: false,
  data: null, // the answer of /v1/admin/named
  filter: "all",
  search: "",
  expanded: new Set(),
};

const nel = {
  tabCertificates: document.getElementById("tab-certificates"),
  tabNamed: document.getElementById("tab-named"),
  certView: document.getElementById("cert-view"),
  namedView: document.getElementById("named-view"),
  summary: document.getElementById("named-summary"),
  filter: document.getElementById("named-filter"),
  search: document.getElementById("named-search"),
  refreshButton: document.getElementById("named-refresh-button"),
  addToggle: document.getElementById("named-add-toggle"),
  releaseButton: document.getElementById("named-release-button"),
  addPanel: document.getElementById("named-add-panel"),
  json: document.getElementById("named-json"),
  addRelease: document.getElementById("named-add-release"),
  addButton: document.getElementById("named-add-button"),
  addStatus: document.getElementById("named-add-status"),
  authoritiesSummary: document.getElementById("authorities-summary"),
  authorityBody: document.getElementById("authority-table-body"),
  tableBody: document.getElementById("named-table-body"),
  empty: document.getElementById("named-empty"),
  unavailable: document.getElementById("named-unavailable"),
};

// --- server API ---

async function fetchNamed() {
  const response = await fetch(apiUrl("/v1/admin/named"));
  if (response.status === 404) return null; // a server before map version 3
  return checked(response, "listing named records");
}

async function removeNamed(keys) {
  return checked(
    await fetch(apiUrl("/v1/admin/named/remove"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ records: keys }),
    }),
    "remove"
  );
}

async function addNamed(body) {
  const response = await fetch(apiUrl("/v1/named"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  });
  if (response.status === 409) {
    const text = await response.json().catch(() => ({}));
    throw new Error(`Slot held by another authority: ${text.error || "conflict"}`);
  }
  return checked(response, "add");
}

// --- records ---

function payloadOf(entry) {
  return (entry.record && typeof entry.record === "object" && entry.record.payload) || {};
}

function keyOf(entry) {
  return `${entry.type}|${entry.name}|${entry.slot}|${entry.released}`;
}

function daysUntil(value) {
  return Math.floor((new Date(value).getTime() - Date.now()) / 86400000);
}

// what happens to the record, in one badge and a note
function namedStatus(entry, all) {
  const signedUntil = entry.record && entry.record.not_valid_after;
  if (!entry.released) {
    const replaces = all.some((e) => e.released && e.type === entry.type && e.name === entry.name && e.slot === entry.slot);
    return { label: "Pending", kind: "pending", note: replaces ? "replaces the current record at the next release" : "in the map after the next release" };
  }
  if (entry.expired) {
    const removed = signedUntil && new Date(entry.not_valid_after) < new Date(signedUntil);
    return { label: removed ? "Removed" : "Expired", kind: "expired", note: "leaves the map at the next release" };
  }
  const days = daysUntil(entry.not_valid_after);
  if (days < EXPIRING_DAYS) {
    const renewal = all.some((e) => !e.released && e.type === entry.type && e.name === entry.name && e.slot === entry.slot);
    const note = `expires in ${plural(Math.max(days, 0), "day")}` + (renewal ? ", renewal pending" : "");
    return { label: "In map", kind: "active", note, warn: !renewal };
  }
  return { label: "In map", kind: "active" };
}

// realm-name matching of the wifi extension: "ethz.ch" exactly, "*.ethz.ch" subrealms only
function realmCovers(pattern, realm) {
  const p = String(pattern).toLowerCase();
  const r = String(realm).toLowerCase();
  return p.startsWith("*.") ? r.endsWith(p.slice(1)) : p === r;
}

// the live (not expired) certificates of admin.js with a wifi extension
function liveWifiSites() {
  return state.entries
    .filter((e) => !e.expired && e.certificate && e.certificate.extensions && e.certificate.extensions.wifi)
    .map((e) => ({ id: e.certificate.certificate_id || e.hash, wifi: e.certificate.extensions.wifi }));
}

function serverSet(servers, field) {
  return new Set((servers || []).flatMap((s) => s[field] || []).map((v) => String(v).toLowerCase()));
}

function sameSet(a, b) {
  return a.size === b.size && [...a].every((v) => b.has(v));
}

/**
 * Where a realm record is used: the sites registered in its federation (a
 * visitor from the realm gets this record there), and the sites that also
 * list their own servers for the realm (its local users), compared with the
 * record: the same servers should be described the same way.
 */
function realmUsage(entry) {
  const payload = payloadOf(entry);
  const federation = String(payload.federation || "").toLowerCase();
  const sites = liveWifiSites();
  const visited = sites.filter((s) => s.wifi.enterprise && String(s.wifi.enterprise.federation || "").toLowerCase() === federation);
  const local = [];
  for (const site of sites) {
    for (const group of (site.wifi.enterprise && site.wifi.enterprise.aaa) || []) {
      if (!(group.realms || []).some((p) => realmCovers(p, entry.name))) continue;
      const names = sameSet(serverSet(group.servers, "names"), serverSet(payload.servers, "names"));
      const cas = sameSet(serverSet(group.servers, "ca_spki_sha256"), serverSet(payload.servers, "ca_spki_sha256"));
      local.push({ site, consistent: names && cas, names, cas });
    }
  }
  return { federation, visited, local };
}

function usageCell(entry) {
  const td = node("td", { className: "details" });
  if (entry.type !== "realm") {
    td.appendChild(node("span", { className: "muted", text: "-" }));
    return td;
  }
  const usage = realmUsage(entry);
  if (usage.visited.length === 0) {
    td.appendChild(node("div", { className: "muted", text: `No site registered in ${usage.federation || "its federation"}` }));
  } else {
    td.appendChild(node("div", { text: `Visitors at ${plural(usage.visited.length, "site")} in ${usage.federation}` }));
    const shown = usage.visited.slice(0, 5).map((s) => `${s.wifi.ssid || "?"} (${s.id})`).join(", ");
    td.appendChild(node("div", { className: "muted", text: shown + (usage.visited.length > 5 ? `, +${usage.visited.length - 5}` : "") }));
  }
  for (const l of usage.local) {
    const what = l.consistent ? "same servers" : `differs: ${[!l.names && "server names", !l.cas && "CA pins"].filter(Boolean).join(", ")}`;
    td.appendChild(node("div", {},
      node("span", { className: "chip " + (l.consistent ? "ok" : "warn"), text: `local users at ${l.site.id}` }),
      node("span", { className: "muted", text: what })));
  }
  return td;
}

function realmDetails(payload) {
  const box = node("div", { className: "ext-details" });
  box.appendChild(node("div", { className: "ext-title", text: [payload.display_name, payload.federation && `federation ${payload.federation}`].filter(Boolean).join(" · ") || "(no name)" }));
  add(box, line("EAP", (payload.eap_methods || []).map((m) => [m.method, ...(m.phase2 || [])].join("/")).join(", ")));
  add(box, line("Outer identity", payload.outer_identity));
  for (const server of payload.servers || []) {
    const pins = [];
    if ((server.pinned_spki_sha256 || []).length) pins.push(plural(server.pinned_spki_sha256.length, "leaf pin"));
    if ((server.ca_spki_sha256 || []).length) pins.push(plural(server.ca_spki_sha256.length, "CA pin"));
    if ((server.ca_certificates || []).length) pins.push(plural(server.ca_certificates.length, "CA certificate"));
    add(box, line("Server", `${(server.names || []).join(", ") || "(no name)"} · ${pins.join(", ")}`));
  }
  add(box, line("Support", payload.support_url));
  return box;
}

function namedDetailsCell(entry) {
  const td = node("td", { className: "details" });
  const payload = payloadOf(entry);
  if (entry.type === "realm") td.appendChild(realmDetails(payload));
  else td.appendChild(node("div", { className: "ext-details" }, line("Fields", Object.keys(payload).join(", ") || "-")));
  return td;
}

function renderNamedEntry(entry, all) {
  const status = namedStatus(entry, all);
  const key = keyOf(entry);
  const rows = [];

  const tr = node("tr", { className: "cert-row" });
  tr.tabIndex = 0;
  tr.setAttribute("aria-expanded", String(named.expanded.has(key)));

  const statusTd = node("td", {}, node("span", { className: `badge ${status.kind}`, text: status.label }));
  if (status.note) statusTd.appendChild(node("div", { className: status.warn ? "" : "muted", text: status.note }));
  if (status.warn) statusTd.lastChild.appendChild(node("span", { className: "chip warn", text: "renew" }));
  tr.appendChild(statusTd);

  tr.appendChild(node("td", {},
    node("div", { className: "cert-id", text: entry.name }),
    node("div", { className: "muted", text: `${entry.type} · slot ${entry.slot}` })));

  const authorityTd = node("td", {}, node("div", { text: entry.authority }));
  if (!entry.accredited) authorityTd.appendChild(node("span", { className: "chip error", text: "not accredited", title: "Not in the authorities file: the record can't be renewed" }));
  tr.appendChild(authorityTd);

  tr.appendChild(namedDetailsCell(entry));
  const signed = entry.record || {};
  tr.appendChild(node("td", {},
    signed.not_valid_before ? node("div", { text: `from ${formatDate(signed.not_valid_before)}` }) : null,
    node("div", { text: `until ${formatDate(signed.not_valid_after || entry.not_valid_after)}` })));
  tr.appendChild(usageCell(entry));

  const actions = node("td");
  if (!(entry.released && entry.expired)) {
    const button = node("button", { className: "danger", text: entry.released ? "Remove" : "Withdraw" });
    button.type = "button";
    button.addEventListener("click", (e) => {
      e.stopPropagation();
      onRemoveNamed(entry, button);
    });
    actions.appendChild(button);
  }
  tr.appendChild(actions);

  const toggle = () => {
    if (named.expanded.has(key)) named.expanded.delete(key);
    else named.expanded.add(key);
    renderNamed();
  };
  tr.addEventListener("click", toggle);
  tr.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggle();
    }
  });
  rows.push(tr);

  if (named.expanded.has(key)) {
    const td = node("td", { className: "raw" });
    td.colSpan = 7;
    add(td, line("Hash in the named tree (SHA-256 of the stored bytes)", entry.hash));
    add(td, line("Lookup", `GET /v1/named/${entry.type}/${entry.name}`));
    td.appendChild(node("pre", { text: JSON.stringify(entry.record, null, 2) }));
    rows.push(node("tr", { className: "raw-row" }, td));
  }
  return rows;
}

function namedMatches(entry, all) {
  const status = namedStatus(entry, all);
  if (named.filter === "map" && status.label !== "In map") return false;
  if (named.filter === "pending" && status.label !== "Pending") return false;
  if (named.filter === "leaving" && status.kind !== "expired") return false;
  if (named.filter === "attention" && !(status.warn || !entry.accredited ||
      (entry.type === "realm" && realmUsage(entry).local.some((l) => !l.consistent)))) return false;
  if (!named.search) return true;
  return JSON.stringify([entry.authority, entry.slot, entry.record]).toLowerCase().includes(named.search);
}

function renderNamedFilter(all) {
  const count = (f) => {
    const saved = named.filter;
    named.filter = f;
    const searched = named.search;
    named.search = "";
    const n = all.filter((e) => namedMatches(e, all)).length;
    named.filter = saved;
    named.search = searched;
    return n;
  };
  const options = [
    ["all", `All (${all.length})`],
    ["map", `In map (${count("map")})`],
    ["pending", `Pending (${count("pending")})`],
    ["leaving", `Leaving (${count("leaving")})`],
    ["attention", `Needs attention (${count("attention")})`],
  ];
  nel.filter.textContent = "";
  for (const [value, label] of options) {
    const button = node("button", { className: "toggle", text: label });
    button.type = "button";
    button.setAttribute("aria-pressed", String(value === named.filter));
    button.addEventListener("click", () => {
      named.filter = value;
      renderNamed();
    });
    nel.filter.appendChild(button);
  }
}

function scopeText(type, scope) {
  if (type === "realm" && scope && typeof scope === "object") {
    return `realm: ${scope.federation} · ${(scope.realm_suffixes || []).map((s) => (s === "." ? "any realm" : `.${s}`)).join(", ")}`;
  }
  return `${type}: ${JSON.stringify(scope)}`;
}

function renderAuthorities(data) {
  nel.authorityBody.textContent = "";
  const records = data.records || [];
  const authorities = data.authorities || [];
  for (const authority of authorities) {
    const own = records.filter((r) => r.authority === authority.id);
    const tr = node("tr");
    tr.appendChild(node("td", { className: "cert-id", text: authority.id }));
    const scopes = node("td");
    for (const [type, scope] of Object.entries(authority.scopes || {})) scopes.appendChild(node("div", { text: scopeText(type, scope) }));
    tr.appendChild(scopes);
    tr.appendChild(node("td", {}, node("code", { text: (authority.key_sha256 || "").slice(0, 16) + "…", title: authority.key_sha256 })));
    tr.appendChild(node("td", { text: `${own.filter((r) => r.released).length} in map, ${own.filter((r) => !r.released).length} pending` }));
    nel.authorityBody.appendChild(tr);
  }
  const orphans = [...new Set(records.filter((r) => !r.accredited).map((r) => r.authority))];
  for (const id of orphans) {
    const tr = node("tr");
    tr.appendChild(node("td", { className: "cert-id", text: id }));
    tr.appendChild(node("td", {}, node("span", { className: "chip error", text: "not in the authorities file" })));
    tr.appendChild(node("td", { text: "-" }));
    tr.appendChild(node("td", { text: plural(records.filter((r) => r.authority === id).length, "record") }));
    nel.authorityBody.appendChild(tr);
  }
  if (!authorities.length && !orphans.length) {
    const td = node("td", { className: "muted", text: "None: the server was started without --authorities, so it accepts no named records." });
    td.colSpan = 4;
    nel.authorityBody.appendChild(node("tr", {}, td));
  }
  nel.authoritiesSummary.textContent = `Authorities (${authorities.length})` + (orphans.length ? `, ${orphans.length} no longer accredited` : "");
}

function renderNamed() {
  const data = named.data;
  nel.unavailable.hidden = named.available;
  if (!data) {
    nel.tableBody.textContent = "";
    nel.empty.hidden = true;
    return;
  }
  const all = data.records || [];
  renderNamedFilter(all);
  renderAuthorities(data);
  const shown = all.filter((e) => namedMatches(e, all));
  nel.tableBody.textContent = "";
  for (const entry of shown) for (const row of renderNamedEntry(entry, all)) nel.tableBody.appendChild(row);
  nel.empty.hidden = shown.length > 0;

  const pending = all.filter((e) => !e.released).length;
  nel.summary.textContent =
    `${plural(data.tree_size, "name")} in the map` +
    (pending ? `, ${pending} pending` : "") +
    (shown.length !== all.length ? ` · showing ${shown.length} of ${all.length}` : "");
  nel.summary.title = data.tree_root ? `named root ${data.tree_root}` : "";
}

/** Realm records of a federation, for the certificates tab (admin.js). */
function realmRecordsIn(federation) {
  if (!named.data) return null;
  const f = String(federation).toLowerCase();
  const records = (named.data.records || []).filter((r) => r.type === "realm" && r.released && !r.expired &&
    String(payloadOf(r).federation || "").toLowerCase() === f);
  return `${plural(records.length, "realm record")} in ${federation}`;
}

async function loadNamed() {
  try {
    const data = await fetchNamed();
    named.available = data !== null;
    named.data = data;
    nel.tabNamed.hidden = !named.available;
  } catch (e) {
    named.data = null;
    nel.summary.textContent = `Couldn't load named records: ${e.message}`;
  }
  renderNamed();
  render(); // the certificates tab shows the visitors' realm records
}

// --- actions ---

async function onRemoveNamed(entry, button) {
  const what = entry.released
    ? `Remove ${entry.type} "${entry.name}" (${entry.slot})?\n\nIt leaves the map at the next release. Its authority can register it again.`
    : `Withdraw the pending ${entry.type} "${entry.name}" (${entry.slot})?\n\nIt never reaches the map.`;
  if (!confirm(what)) return;
  button.disabled = true;
  try {
    await removeNamed([{ type: entry.type, name: entry.name, slot: entry.slot, released: entry.released }]);
    await loadNamed();
  } catch (e) {
    alert(`Couldn't remove: ${e.message}`);
    button.disabled = false;
  }
}

async function onAddNamed() {
  const text = nel.json.value.trim();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    setStatus(nel.addStatus, `Not valid JSON: ${e.message}`, "error");
    return;
  }
  const count = Array.isArray(parsed) ? parsed.length : 1;
  // the signed bytes as they are: the server stores and hashes exactly these
  const body = Array.isArray(parsed) ? text : `[${text}]`;
  nel.addButton.disabled = true;
  setStatus(nel.addStatus, `Adding ${plural(count, "record")}...`, "");
  try {
    await addNamed(body);
    if (nel.addRelease.checked) {
      setStatus(nel.addStatus, "Added, releasing...", "");
      await release();
      setStatus(nel.addStatus, `Added and released ${plural(count, "record")}.`, "ok");
    } else {
      setStatus(nel.addStatus, `Added ${plural(count, "record")}; in the map after the next release.`, "ok");
    }
    nel.json.value = "";
    await load(); // certificates too: the release also removes expired ones
  } catch (e) {
    setStatus(nel.addStatus, e.message, "error");
  } finally {
    nel.addButton.disabled = false;
  }
}

async function onReleaseNamed() {
  nel.releaseButton.disabled = true;
  try {
    const result = await release();
    nel.summary.textContent = `Released (tree size ${result.new_tree_size}).`;
    await load();
  } catch (e) {
    alert(`Release failed: ${e.message}`);
  } finally {
    nel.releaseButton.disabled = false;
  }
}

function selectTab(namedTab) {
  nel.tabNamed.setAttribute("aria-selected", String(namedTab));
  nel.tabCertificates.setAttribute("aria-selected", String(!namedTab));
  nel.namedView.hidden = !namedTab;
  nel.certView.hidden = namedTab;
  sessionStorage.setItem("geopki_admin_tab", namedTab ? "named" : "certificates");
}

nel.tabCertificates.addEventListener("click", () => selectTab(false));
nel.tabNamed.addEventListener("click", () => selectTab(true));
nel.refreshButton.addEventListener("click", loadNamed);
nel.releaseButton.addEventListener("click", onReleaseNamed);
nel.addButton.addEventListener("click", onAddNamed);
nel.addToggle.addEventListener("click", () => {
  nel.addPanel.hidden = !nel.addPanel.hidden;
  nel.addToggle.setAttribute("aria-expanded", String(!nel.addPanel.hidden));
});
nel.search.addEventListener("input", () => {
  named.search = nel.search.value.trim().toLowerCase();
  renderNamed();
});
if (sessionStorage.getItem("geopki_admin_tab") === "named") selectTab(true);
