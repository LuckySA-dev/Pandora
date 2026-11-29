// One device: faceplate, overview, config (compliance + backups + diff), push, terminal, history.
import { api } from "../api.js";
import { faceplate } from "../faceplate.js";
import { on } from "../live.js";
import {
  ago, attempt, confirmDialog, deviceName, dialog, html, PATH_LABEL, reachTag, render, ROLE_LABEL, stateBadge, toast, when, WIRELESS,
} from "../ui.js";

const TABS = [["overview", "Overview"], ["config", "Config"], ["push", "Push config"], ["terminal", "Terminal"], ["history", "History"]];
const bytes = (v) => {
  const n = Number(v);
  if (!Number.isFinite(n)) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, x = n;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  return `${x.toFixed(x < 10 && i ? 1 : 0)} ${u[i]}`;
};

export async function mount(root, params) {
  const id = Number(params.id);
  const tab = TABS.some(([k]) => k === params.tab) ? params.tab : "overview";
  // embed: inside a topology window (Packet Tracer style): a sidebar instead of tabs, switched in place
  const st = { id, tab, det: null, backups: [], picked: [], text: "", comp: null, pushes: [], events: [], out: "", term: null,
    root, embed: !!params.embed, port: null };

  const draw = () => render(root, view(st));
  const loadDet = async () => { st.det = await api.get(`/api/devices/${id}`); };
  const loadTab = async () => {
    if (st.tab === "config") {
      [st.backups, st.comp] = await Promise.all([api.get(`/api/devices/${id}/backups`), api.get(`/api/devices/${id}/compliance`)]);
      await showPicked(st);
    }
    if (st.tab === "push" || st.tab === "history") st.pushes = await api.get(`/api/devices/${id}/configs`);
    if (st.tab === "history") st.events = await api.get("/api/events", { device_id: id, limit: 500 });
  };
  try { await loadDet(); } catch (e) { render(root, html`<div class="panel empty">${e.message}. <a href="#/devices">Back to devices</a></div>`); return; }
  await loadTab();
  draw();
  if (st.tab === "terminal") openTerminal(st);

  root.onclick = async (e) => {
    const side = st.embed && (e.target.closest("[data-tab]") || e.target.closest("[data-fp-port]"));
    if (side) {
      closeTerminal(st);
      st.tab = side.dataset.tab || "port";
      st.port = side.dataset.portName || side.dataset.fpPort || null;
      await loadTab(); draw();
      if (st.tab === "terminal") openTerminal(st);
      return;
    }
    const b = e.target.closest("[data-act]");
    if (!b) return;
    const act = b.dataset.act;
    if (act === "poll") { await attempt(() => api.post(`/api/snmp/poll/${id}`), "Polled"); await loadDet(); draw(); }
    if (act === "backup") { const r = await attempt(() => api.post(`/api/devices/${id}/backups`)); if (r) toast(r.changed ? "New backup saved" : "No change since the last backup", "ok"); }
    if (act === "check") { await attempt(() => api.post(`/api/devices/${id}/compliance`), "Compliance checked"); }
    if (act === "fix") await fix(st);
    if (act === "ack") await ack(+b.dataset.id);
    if (act === "forgetkey" && confirm("Trust the key this device shows next time? Only do this if the box was replaced or reset; otherwise someone may be answering in its place.")) {
      await attempt(() => api.post(`/api/devices/${id}/forget-host-key`), "Key forgotten: the next login pins the new one"); await loadDet(); draw();
    }
    if (act === "login") { const { login } = await import("./devices.js"); await login(id); }
    if (act === "reset") {
      const r = await dialog({
        title: "Reset to factory state?",
        body: html`<p>Use this after <code>write erase</code> + reload, or when a box was swapped. PandoraBox forgets that
          it configured this device: its problems, compliance result and SSH key are cleared and it waits to be onboarded
          again. Nothing is sent to the device.</p>
          <label class="check"><input type="checkbox" name="release"> Also free its hostname, management IP and reserved ports</label>`,
        actions: [{ label: "Cancel", value: false }, { label: "Reset", value: true, kind: "primary" }],
      });
      if (r.value) { await attempt(() => api.post(`/api/devices/${id}/reset`, { confirm: true, release: r.form.release === "on" }), "Reset: onboard it again from Devices"); await loadDet(); draw(); }
    }
    if (act === "remove" && await confirmDialog("Remove from inventory?", html`<p>${deviceName(st.det.device)} and everything PandoraBox
        stored about it (backups, problems, address, SSH key) are deleted. Nothing is sent to the device. If it is still
        cabled, it shows up again as a new device.</p>`, "Remove", "danger")) {
      if (await attempt(() => api.post(`/api/devices/${id}/remove`, { confirm: true }), "Removed")) location.hash = "#/devices";
    }
    if (act === "telnet-on" && await confirmDialog("Log in to this box over Telnet?", html`<p>Only for an IOS image without
        crypto (no K9 in <code>show version</code>), which has no SSH server. Telnet sends the login in clear text: use it
        only on PandoraBox's own provisioning network. SSH is still used whenever the box answers on it.</p>
        <p>Then upgrade it to a K9 image here: that turns SSH on and Telnet off again.</p>`, "Allow Telnet for this box")) {
      await attempt(() => api.post(`/api/devices/${id}/telnet`, { allow: true, confirm: true }), "Telnet allowed for this box");
      await loadDet(); draw();
    }
    if (act === "telnet-off") {
      await attempt(() => api.post(`/api/devices/${id}/telnet`, { allow: false, confirm: true }), "Telnet off for this box");
      await loadDet(); draw();
    }
    if (act === "upgrade") await upgradeDialog(st, async () => { await loadDet(); draw(); });
    if (act === "port") await portDialog(st, b.dataset.port, b.dataset.up === "1", async () => { await loadDet(); draw(); });
    if (act === "bb-add") await backboneDialog(st, async () => { await loadDet(); await backboneScan(st, draw); });
    if (act === "bb-scan") await backboneScan(st, draw);
    if (act === "aps-scan" && await attempt(() => api.post(`/api/devices/${id}/aps/scan`), "AP list read from the controller")) { await loadDet(); draw(); }
    if (act === "bb-stop" && await confirmDialog("Stop being a provisioning backbone?", html`<p>Its provisioning ports go back to
        factory defaults (<code>default interface</code>): boxes plugged in there lose the provisioning network.</p>`, "Stop", "danger")) {
      if (await attempt(() => api.post(`/api/devices/${id}/backbone/stop`, { confirm: true }), "Provisioning ports back to defaults")) {
        st.bb = null; await loadDet(); draw();
      }
    }
    if (act === "desc") await saveDesc(st, async () => { await loadDet(); draw(); });
    if (act === "dry" || act === "send") await push(st, act === "dry", draw);
    if (act === "connect") openTerminal(st);
    if (act === "break") { st.term?.send({ break: true }); st.term?.xterm.focus(); }
    if (act === "ctrlc") { st.term?.send({ data: "\x03" }); st.term?.xterm.focus(); }
    if (act === "full") {
      const p = root.querySelector("#term-panel");
      if (document.fullscreenElement) document.exitFullscreen(); else p?.requestFullscreen?.();
      setTimeout(() => st.term?.xterm.focus(), 200);
    }
    if (["backup", "check", "fix", "ack"].includes(act)) { await loadDet(); await loadTab(); draw(); }
  };
  root.onchange = async (e) => {
    if (e.target.dataset.toggle) { // the port pane's on/off switch: ask, send, then show what the box says now
      await portDialog(st, e.target.dataset.toggle, e.target.checked, async () => {});
      await loadDet(); draw();
      return;
    }
    if (e.target.dataset.pick) {
      const v = Number(e.target.dataset.pick);
      st.picked = e.target.checked ? [...st.picked, v].slice(-2) : st.picked.filter((x) => x !== v);
      await showPicked(st);
      draw();
    }
  };
  let t;
  // Live refresh redraws the page, which would wipe an open terminal or what is being typed: leave those alone.
  const later = () => {
    if (st.tab === "terminal" || (root.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName))) return;
    clearTimeout(t);
    t = setTimeout(async () => { await loadDet(); if (st.tab === "config") await loadTab(); draw(); }, 300);
  };
  const mine = (d) => d && (d.id === id || d.device_id === id);
  const offs = [on("device", (d) => mine(d) && later()), on("snmp", (d) => mine(d) && later()),
    on("problem", (d) => mine(d) && later()), on("backup", (d) => mine(d) && later()), on("compliance", (d) => mine(d) && later())];
  return () => { offs.forEach((f) => f()); clearTimeout(t); closeTerminal(st); };
}

// ---- the topology window: a sidebar by category, like a Packet Tracer device window --------------
function windowView(st) {
  const { device: d, interfaces } = st.det;
  const ap = d.role === "access_point", wireless = WIRELESS.has(d.role);
  const ports = wireless ? [] : interfaces.filter((i) => i.kind !== "other");
  const groups = [
    ["Management", [["overview", "Overview"], !wireless && ["physical", "Physical"]]],
    ["Interfaces", ports.map((i) => ["port", i.name, i])],
    ["Config", !ap && [["config", "Backups and compliance"], ["push", "Push config"]]],
    ["CLI", !ap && [["terminal", "Terminal"]]],
    ["Log", [["history", "History"]]],
  ].map(([g, items]) => [g, (items || []).filter(Boolean)]).filter(([, items]) => items.length);
  const item = ([k, label, i]) => {
    const cur = st.tab === k && (k !== "port" || st.port === label);
    return html`<button type="button" class="nw-item" data-tab="${k}" ${i ? html`data-port-name="${label}"` : ""} aria-current="${cur}">
      ${i ? html`<span class="led ${i.admin === "down" ? "" : i.oper === "up" ? "green" : "red"}"></span>` : ""}${label}</button>`;
  };
  const panes = { overview, physical, port: portPane, config, push: pushTab, terminal, history };
  return html`<div class="nw-layout">
    <nav class="nw-side" aria-label="Device sections">${groups.map(([g, items]) => html`<div class="nw-group">${g}</div>${items.map(item)}`)}
      ${!ports.length && !wireless ? html`<div class="nw-group">Interfaces</div><p class="muted nw-note">${d.state === "provisioned" ? "Shown after the first SNMP poll." : "Shown once it is configured and polled."}</p>` : ""}</nav>
    <div class="nw-body">
      <div class="nw-head">${stateBadge(d.status || d.state)} <span class="muted">${d.pid || "Model unknown"}${d.mgmt_ip || d.ip ? `, ${d.mgmt_ip || d.ip}` : ""}</span>
        <span class="actions">${d.state === "needs_credentials" ? html`<button class="btn small primary" data-act="login">Enter login</button>` : ""}
          ${ap ? "" : html`<button class="btn small" data-act="poll" ${d.ip ? "" : "disabled"}>Poll now</button>
          <button class="btn small" data-act="backup" ${d.ip ? "" : "disabled"}>Back up now</button>`}</span></div>
      ${(panes[st.tab] || overview)(st)}
    </div></div>`;
}

function physical(st) {
  const { device: d, interfaces, problems } = st.det;
  return html`${faceplate(d, { interfaces, severity: problems[0]?.severity })}
    <p class="muted" style="margin-top:10px">${interfaces.length ? "Click a port to open its settings." : "Ports become clickable after the first SNMP poll."}</p>`;
}

// One port, like Packet Tracer's interface page: port status on/off, description, what the last poll saw.
function portPane(st) {
  const i = st.det.interfaces.find((x) => x.name === st.port);
  if (!i) return html`<p class="muted">${st.port} was not in the last poll.</p>`;
  const ready = st.det.device.state === "provisioned";
  const why = i.protected ? `In use by PandoraBox (${i.protected}): it stays on so PandoraBox can reach the box.` : "";
  return html`<section class="panel"><h2>${i.name}${i.kind === "uplink" ? html` <span class="kind-tag">uplink</span>` : ""}</h2>
    <dl class="facts" style="margin-top:8px">
      <dt>Port status</dt><dd><label class="check"><input type="checkbox" data-toggle="${i.name}" ${i.admin === "down" ? "" : "checked"}
        ${why || !ready ? "disabled" : ""}> On</label>${why ? html`<div class="sub">${why}</div>` : ""}</dd>
      <dt>Link</dt><dd>${linkState(i)}</dd>
      <dt>Speed</dt><dd>${speed(i.speed) || html`<span class="muted">unknown</span>`}</dd>
      <dt>Traffic</dt><dd>in ${bps(i.in_bps)}, out ${bps(i.out_bps)}</dd>
      <dt>Errors</dt><dd class="${i.errors ? "warn-text" : ""}">${i.errors ?? 0}</dd>
      <dt><label for="nw-desc">Description</label></dt><dd><div style="display:flex;gap:8px">
        <input id="nw-desc" value="${i.alias || ""}" maxlength="200" style="flex:1;min-width:0">
        <button class="btn small" data-act="desc" ${ready ? "" : "disabled"}>Save</button></div></dd>
    </dl>
    <p class="muted hint">Changes go to the box over SSH and are saved. For other settings of this port, use Push config.</p></section>`;
}

async function saveDesc(st, done) {
  const v = st.root.querySelector("#nw-desc").value.replace(/[\r\n]+/g, " ").trim();
  const text = `interface ${st.port}\n ${v ? `description ${v}` : "no description"}`;
  const r = await attempt(() => api.post(`/api/devices/${st.id}/config`, { text, dry_run: false, override: false }));
  if (!r) return;
  if (r.output == null) return toast(`Not sent: ${(r.blocked || []).join("; ") || "blocked"}`, "error");
  toast("Description saved", "ok");
  await attempt(() => api.post(`/api/snmp/poll/${st.id}`));
  await done();
}

// ---- ports and health (SNMP) ---------------------------------------------------------------
function linkState(i) {
  if (i.admin === "down") return html`<span class="state"><span class="led"></span>shut down</span>`;
  const led = i.oper === "up" ? "green" : i.oper === "down" ? "red" : "";
  return html`<span class="state"><span class="led ${led}"></span>${i.oper || ""}</span>`;
}
const speed = (mbps) => { const n = Number(mbps); return !n ? "" : n >= 1000 ? `${n / 1000} Gb/s` : `${n} Mb/s`; };
const bps = (v) => {
  const n = Number(v);
  if (v == null || !Number.isFinite(n)) return html`<span class="sub">…</span>`;
  const u = ["b/s", "kb/s", "Mb/s", "Gb/s"];
  let i = 0, x = n;
  while (x >= 1000 && i < u.length - 1) { x /= 1000; i += 1; }
  return `${x < 10 && i ? x.toFixed(1) : Math.round(x)} ${u[i]}`;
};
function health(h) {
  if (!h) return "";
  const up = Number(h.uptime);
  const uptime = Number.isFinite(up) && h.uptime != null ? (up < 360000 ? `${Math.round(up / 6000)} min` : up < 8640000 ? `${Math.round(up / 360000)} h` : `${Math.round(up / 8640000)} days`) : "";
  const bad = (h.env || []).filter((e) => !["normal", "notPresent"].includes(e.state));
  return html`${uptime ? html`<dt>Uptime</dt><dd>${uptime}</dd>` : ""}
    ${h.mem_pct != null ? html`<dt>Memory</dt><dd>${h.mem_pct}% used</dd>` : ""}
    ${(h.env || []).length ? html`<dt>Fans, power, temp.</dt><dd>${bad.length
      ? bad.map((e, i) => html`${i ? ", " : ""}<span class="warn-text">${e.name}: ${e.state}</span>`)
      : `all normal (${h.env.length} sensors${h.env.filter((e) => e.value).map((e) => `, ${e.name} ${e.value} °C`).join("")})`}</dd>` : ""}`;
}

async function portDialog(st, port, up, done) {
  const ok = await confirmDialog(up ? `Enable ${port}?` : `Shut down ${port}?`, html`<p>PandoraBox logs in to
    ${deviceName(st.det.device)} and sends <code>interface ${port}</code> / <code>${up ? "no shutdown" : "shutdown"}</code>,
    then saves the configuration.${up ? "" : " Whatever is plugged into it loses its link."}</p>`, up ? "Enable port" : "Shut down port", up ? "primary" : "danger");
  if (!ok) return;
  if (await attempt(() => api.post(`/api/devices/${st.id}/ports/admin`, { port, up, confirm: true }), up ? `${port} enabled` : `${port} shut down`)) {
    await attempt(() => api.post(`/api/snmp/poll/${st.id}`));
    await done();
  }
}

async function upgradeDialog(st, done) {
  const { folder, images } = await api.get("/api/images");
  const k9 = images.filter((i) => i.k9);
  if (!k9.length) {
    await dialog({
      title: "No K9 image yet",
      body: html`<p>Download the K9 (crypto) image for ${st.det.device.pid || "this model"} from software.cisco.com with your
        Cisco account, and put the <code>.bin</code> file in:</p><pre class="config">${folder}</pre>
        <p class="muted">${images.length ? `Found ${images.map((i) => i.name).join(", ")}, but no K9 in the name: that image has no SSH either.` : "The folder is empty."}</p>`,
      actions: [{ label: "Close", value: false }],
    });
    return;
  }
  const r = await dialog({
    title: "Upgrade to a K9 image",
    body: html`<label class="field" for="up-img">Image</label>
      <select id="up-img" name="image">${k9.map((i) => html`<option value="${i.name}">${i.name} (${Math.round(i.size / 1e6)} MB)</option>`)}</select>
      <p style="margin-top:12px">PandoraBox copies it over TFTP, checks its MD5 on the box, makes it the boot image, saves and
        <b>reloads the box</b> (it is offline for several minutes). Then it makes RSA keys, checks that an SSH login works,
        merges the configuration over SSH and turns Telnet off. If a step fails, it stops there and says why.</p>`,
    actions: [{ label: "Cancel", value: false }, { label: "Copy, check and reload", value: true, kind: "primary" }],
  });
  if (!r.value) return;
  if (await attempt(() => api.post(`/api/devices/${st.id}/upgrade`, { image: r.form.image, confirm: true }), "Upgrade started: progress shows under Access")) await done();
}

async function showPicked(st) {
  const [a, b] = [...st.picked].sort((x, y) => x - y);
  if (a && b) st.text = { diff: (await api.get(`/api/backups/${a}/diff/${b}`)).diff };
  else if (a || st.backups[0]) st.text = { config: (await api.get(`/api/backups/${a || st.backups[0].id}`)).text };
  else st.text = null;
}

function view(st) {
  if (st.embed) return windowView(st);
  const { device: d, interfaces, problems } = st.det;
  // an AP is never logged in to: its config lives on the controller, so only what PandoraBox saw and did
  const ap = d.role === "access_point";
  const tabs = ap ? TABS.filter(([k]) => k === "overview" || k === "history") : TABS;
  if (!tabs.some(([k]) => k === st.tab)) st.tab = "overview";
  return html`
  <p style="margin:0 0 6px"><a href="#/devices">Devices</a></p>
  <div class="page-head">
    <div><h1>${deviceName(d)}</h1>
      <p class="lede">${stateBadge(d.status || d.state)} ${d.pid || "Model unknown"}${d.serial ? `, serial ${d.serial}` : ""}${d.version ? `, ${{ iosxe: "IOS-XE", aireos: "AireOS" }[d.os_type] || "IOS"} ${d.version}` : ""}</p></div>
    <div class="actions">
      ${d.state === "needs_credentials" ? html`<button class="btn primary" data-act="login">Enter login</button>` : ""}
      ${ap ? "" : html`<button class="btn" data-act="poll" ${d.ip ? "" : "disabled"}>Poll now</button>
      <button class="btn" data-act="backup" ${d.ip ? "" : "disabled"}>Back up now</button>
      <button class="btn" data-act="check" ${d.ip ? "" : "disabled"}>Check compliance</button>`}
      <button class="btn" data-act="reset" title="After write erase + reload: onboard it again">Reset</button>
      <button class="btn" data-act="remove" title="Delete it from the inventory">Remove</button>
    </div>
  </div>
  ${WIRELESS.has(d.role) ? "" : faceplate(d, { interfaces, severity: problems[0]?.severity })}
  <nav class="tabs" role="tablist">${tabs.map(([k, label]) => html`<a role="tab" href="#/devices/${d.id}/${k}" aria-selected="${st.tab === k}">${label}${k === "config" && st.det.compliance && !st.det.compliance.compliant ? " (drift)" : ""}</a>`)}</nav>
  ${{ overview, config, push: pushTab, terminal, history }[st.tab](st)}`;
}

function overview(st) {
  const { device: d, interfaces, problems } = st.det;
  return html`<div class="grid cols-dash">
    <div class="grid">
      <section class="panel"><h2>Open problems</h2>
        ${problems.length ? problems.map((p) => html`<div class="problem ${p.acked ? "acked" : ""}"><span class="sev sev-${p.severity}"></span>
            <div><div class="msg">${p.message}</div><div class="meta">${ago(p.opened)}${p.acked ? `, acknowledged${p.note ? `: ${p.note}` : ""}` : ""}</div></div>
            ${p.key === "ssh-host-key" ? html`<button class="btn small" data-act="forgetkey">Trust new key</button>` : ""}
            ${p.acked ? html`<span class="sev-pill sev-${p.severity}">${p.severity}</span>` : html`<button class="btn small" data-act="ack" data-id="${p.id}">Acknowledge</button>`}</div>`)
          : html`<p class="muted">No open problems on this device.</p>`}
      </section>
      <section class="panel"><div class="panel-head"><h2>Ports</h2><span class="more muted">${st.det.polled ? `polled ${ago(st.det.polled)}` : "not polled yet"}</span></div>
        ${interfaces.length ? html`<div class="scroll-x"><table class="table ports-table"><thead><tr><th>Port</th><th>Description</th><th>Link</th><th>Speed</th>
            <th title="Bits per second since the last poll">In</th><th title="Bits per second since the last poll">Out</th><th>Errors</th><th></th></tr></thead><tbody>
          ${interfaces.map((i) => html`<tr>
            <td>${i.name}${i.kind === "uplink" ? html` <span class="kind-tag">uplink</span>` : i.kind === "oob" ? html` <span class="kind-tag">OOB mgmt</span>` : ""}</td>
            <td class="sub">${i.alias || ""}</td>
            <td>${linkState(i)}</td>
            <td class="sub">${speed(i.speed)}</td>
            <td>${bps(i.in_bps)}</td><td>${bps(i.out_bps)}</td>
            <td class="${i.errors ? "warn-text" : "sub"}">${i.errors ?? ""}</td>
            <td>${i.kind === "other" ? "" : i.protected ? html`<span class="sub" title="${i.protected}">in use by PandoraBox</span>`
              : html`<button class="btn small" data-act="port" data-port="${i.name}" data-up="${i.admin === "down" ? "1" : ""}">${i.admin === "down" ? "Enable" : "Shut"}</button>`}</td></tr>`)}
          </tbody></table></div>`
          : html`<p class="muted">${d.role === "access_point" ? "An access point is followed through its controller, not polled itself."
            : "Ports appear after the first SNMP poll of a pre-configured device."}</p>`}
      </section>
    </div>
    <div class="grid"><section class="panel"><h2>Details</h2>
      <dl class="facts" style="margin-top:8px">
        <dt>Hostname</dt><dd>${d.hostname || d.alloc_hostname || ""}</dd>
        <dt>Management IP</dt><dd>${d.mgmt_ip || d.ip || ""}</dd>
        <dt>Mgmt ports</dt><dd>${(d.reserved || "").split(",").filter(Boolean).map((p) => html`<span class="tape">${p.trim()}</span>`) || ""}</dd>
        <dt>Role</dt><dd>${ROLE_LABEL[d.role] || d.role || ""}</dd>
        <dt>Delivery</dt><dd>${PATH_LABEL[d.path] || d.path || ""}</dd>
        <dt>Found via</dt><dd>${d.source || ""} ${d.console_port || d.mac || ""}</dd>
        ${st.det.behind ? html`<dt>Plugged into</dt><dd><a href="#/devices/${st.det.behind.switch}">${st.det.behind.switch_name}</a> ${st.det.behind.port}</dd>` : ""}
        <dt>Reachability</dt><dd>${reachTag(d) || html`<span class="muted">not monitored yet</span>`}</dd>
        <dt>CPU (5 min)</dt><dd>${st.det.cpu != null ? `${st.det.cpu}%` : "unknown"}</dd>
        ${health(st.det.health)}
        <dt>Backups</dt><dd>${st.det.backups}${st.det.last_backup ? `, last ${ago(st.det.last_backup)}` : ""}</dd>
        <dt>Compliance</dt><dd>${st.det.compliance ? (st.det.compliance.compliant ? "Compliant" : "Drifted") : "Not checked"}</dd>
        <dt>Note</dt><dd>${d.note || ""}</dd>
      </dl>
    </section>
    ${WIRELESS.has(d.role) ? "" : access(st)}${backbonePanel(st)}${apPanel(st)}</div>
  </div>
  ${st.bb?.active ? backboneTable(st) : ""}${apTable(st)}`;
}

// ---- wireless (aireos.py): a controller lists the APs that joined it; an AP says which controller holds it ----
function apPanel(st) {
  const w = st.det.wireless;
  if (!w || st.det.device.role !== "access_point") return "";
  return html`<section class="panel"><h2>Controller</h2>
    ${w.wlc ? html`<dl class="facts" style="margin-top:8px">
        <dt>Joined</dt><dd><a href="#/devices/${w.wlc.id}">${w.wlc.hostname || `#${w.wlc.id}`}</a></dd>
        <dt>Name there</dt><dd>${w.ap_name || ""}</dd><dt>Address</dt><dd>${w.ap_ip || ""}</dd></dl>`
      : html`<p class="muted">Not seen on a controller yet. Once it is selected, PandoraBox's DHCP sends it to the
        controller (option 43); the controller's AP list then shows it here within 30 seconds.</p>`}
  </section>`;
}

function apTable(st) {
  const w = st.det.wireless;
  if (!w || st.det.device.role !== "wireless_controller") return "";
  return html`<section class="panel" style="margin-top:16px"><div class="panel-head"><h2>Access points</h2>
      <span class="more"><button class="btn small" data-act="aps-scan" ${st.det.device.state === "provisioned" ? "" : "disabled"}>Read AP list now</button></span></div>
    ${w.aps.length ? html`<div class="scroll-x"><table class="table"><thead><tr><th>AP</th><th>Model</th><th>Address</th><th>MAC</th><th>State</th></tr></thead><tbody>
      ${w.aps.map((a) => html`<tr><td><a href="#/devices/${a.id}">${a.hostname || a.ap_name || a.mac}</a></td><td class="sub">${a.pid || ""}</td>
        <td>${a.ip || ""}</td><td class="sub">${a.mac}</td><td>${stateBadge(a.state === "provisioned" ? (a.reach === "offline" ? "offline" : "ready") : a.state)}</td></tr>`)}
      </tbody></table></div>`
      : html`<p class="muted">No AP has joined this controller yet. Plug an AP into the provisioning network, select it in Devices
        (Onboard selected) and it is sent here, named and given its address.</p>`}
  </section>`;
}

// ---- provisioning backbone (backbone.py) --------------------------------------------------------
function backbonePanel(st) {
  const d = st.det.device;
  if (d.role !== "switch_access" || d.state !== "provisioned") return "";
  const on = (st.det.backbone || []).length;
  return html`<section class="panel"><h2>Provisioning backbone</h2>
    ${on ? html`<p>${on} port${on > 1 ? "s" : ""} on the provisioning network: a new box plugged in there reaches PandoraBox
        (DHCP, PnP, AutoInstall) as if it were cabled to this PC, and shows up in Devices.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn primary" data-act="bb-scan">Who is plugged in</button>
          <button class="btn" data-act="bb-add">Add ports…</button><button class="btn" data-act="bb-stop">Stop</button></div>`
      : html`<p class="muted">Keep this PC cabled to this switch and plug new boxes into its free ports instead of into the PC:
        their ports join the provisioning network, and this switch's CDP and MAC tables say which box is on which port.</p>
        <button class="btn" data-act="bb-add">Use as provisioning backbone…</button>`}
  </section>`;
}

function backboneTable(st) {
  return html`<section class="panel" style="margin-top:16px"><div class="panel-head"><h2>Provisioning ports</h2>
      <span class="more muted">read ${ago(st.bb.ts)} from this switch's CDP and MAC tables</span></div>
    <div class="scroll-x"><table class="table"><thead><tr><th>Port</th><th>Link</th><th>Plugged in</th><th>Its port</th><th>Seen as</th></tr></thead><tbody>
    ${st.bb.ports.map((p) => html`<tr><td>${p.port}</td>
      <td><span class="state"><span class="led ${p.link === "up" ? "green" : ""}"></span>${p.link || ""}</span></td>
      <td>${p.device ? html`<a href="#/devices/${p.device.id}">${deviceName(p.device)}</a> ${stateBadge(p.device.state)}`
        : p.macs.length || p.cdp ? html`<span class="muted">not in the inventory yet</span>` : html`<span class="muted">empty</span>`}</td>
      <td class="sub">${p.cdp?.port || ""}</td>
      <td class="sub">${[p.cdp?.name, p.cdp?.platform, ...p.macs].filter(Boolean).join(", ")}</td></tr>`)}
    </tbody></table></div></section>`;
}

async function backboneDialog(st, done) {
  const r0 = await attempt(() => api.get(`/api/devices/${st.id}/backbone`, { candidates: 1 })); // free ports, read now
  if (!r0) return;
  const cands = r0.candidates || [];
  if (!cands.length) {
    await dialog({ title: "No free ports", body: html`<p>Every front-panel port of this switch is taken: PandoraBox's own port,
      uplinks, management links or trunks. Free one, then try again.</p>`, actions: [{ label: "Close", value: false }] });
    return;
  }
  const r = await dialog({
    title: "Ports for new boxes",
    body: html`<p>The ticked ports join the provisioning network (PandoraBox's management VLAN, portfast, enabled).
      Uplinks and PandoraBox's own port are not offered; ports facing a configured device start unticked.</p>
      <div class="list-select" style="max-height:320px;overflow:auto">${cands.map((c) => html`<label>
        <input type="checkbox" name="p:${c.port}" ${c.suggest ? "checked" : ""}>
        <span>${c.port}</span><span class="sub">${c.why || [c.neighbor, c.platform].filter(Boolean).join(", ")}</span></label>`)}</div>`,
    actions: [{ label: "Cancel", value: false }, { label: "Configure these ports", value: true, kind: "primary" }],
  });
  if (!r.value) return;
  const ports = Object.keys(r.form).filter((k) => k.startsWith("p:")).map((k) => k.slice(2));
  if (await attempt(() => api.post(`/api/devices/${st.id}/backbone`, { ports, confirm: true }), `${ports.length} provisioning port(s) configured`)) await done();
}

async function backboneScan(st, draw) {
  const r = await attempt(() => api.get(`/api/devices/${st.id}/backbone`));
  if (r) { st.bb = { ...r, ts: Date.now() / 1000 }; draw(); }
}

// How PandoraBox logs in. Telnet is a per-box exception (an IOS image without crypto has no SSH): allowed by the
// user, shown as clear text, and the way out is a K9 image, which turns SSH on and Telnet off.
function access(st) {
  const a = st.det.access || {};
  const up = a.upgrade;
  return html`<section class="panel"><h2>Access</h2>
    <dl class="facts" style="margin-top:8px">
      <dt>Login</dt><dd>${a.telnet ? html`<span class="state"><span class="led amber"></span>Telnet allowed (clear text), used only while SSH doesn't answer</span>` : "SSH"}</dd>
      ${a.cap_ssh === false ? html`<dt>Image</dt><dd>No crypto (no K9): no SSH server</dd>` : ""}
      ${up ? html`<dt>K9 upgrade</dt><dd>${up.ok === true ? "Done: " : up.ok === false ? html`<span style="color:var(--led-red)">Stopped: </span>` : "Running: "}${up.step}</dd>` : ""}
    </dl>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">
      ${a.telnet ? html`<button class="btn primary" data-act="upgrade">Upgrade to a K9 image…</button>
          <button class="btn" data-act="telnet-off">Stop using Telnet</button>`
        : html`<button class="btn small" data-act="telnet-on" title="Only for an IOS image without crypto">This box has no SSH…</button>`}
    </div>
  </section>`;
}

function config(st) {
  const c = st.comp && st.comp.features ? st.comp : null;
  return html`
  <section class="panel" style="margin-bottom:16px">
    <div class="panel-head"><h2>Compliance</h2>
      <span class="more">${c ? html`checked ${ago(c.ts)}` : ""} <button class="btn small" data-act="check">Check now</button></span></div>
    ${!c ? html`<p class="muted">Not checked yet. A check backs up the running configuration and compares it with what PandoraBox intends for this device.</p>`
      : html`<p>${c.compliant ? "The running configuration matches what PandoraBox intends." : "The running configuration has drifted from what PandoraBox intends."}</p>
        ${c.features.map((f) => html`<div class="feature"><span class="led ${f.compliant ? "green" : "amber"}" style="margin-top:6px"></span>
          <div><b>${featureName(f.name)}</b> <span class="muted">${f.compliant ? "matches" : `${f.missing.length} missing, ${f.extra.length} unexpected`}</span>
          ${f.missing.length || f.extra.length ? html`<ul>${f.missing.map((l) => html`<li>missing: ${l}</li>`)}${f.extra.map((l) => html`<li>unexpected: ${l}</li>`)}</ul>` : ""}</div></div>`)}
        ${!c.compliant && c.remediation.length ? html`<button class="btn primary" style="margin-top:12px" data-act="fix">Review fix</button>` : ""}`}
  </section>
  <section class="panel">
    <div class="panel-head"><h2>Backups</h2><span class="more"><button class="btn small" data-act="backup">Back up now</button></span></div>
    ${st.backups.length ? html`<div class="split">
      <div><p class="muted" style="font-size:13px">Tick two versions to compare them.</p>
        <div class="list-select">${st.backups.map((b) => html`<label><input type="checkbox" data-pick="${b.id}" ${st.picked.includes(b.id) ? "checked" : ""}>
          <span>${when(b.ts)}<span class="sub muted" style="display:block;font-size:12px">checked ${ago(b.checked)}</span></span>
          <span class="delta"><span class="plus">+${b.added}</span> <span class="minus">-${b.removed}</span></span></label>`)}</div></div>
      <div>${st.text?.diff != null ? diffView(st.text.diff) : html`<pre class="config">${st.text?.config || ""}</pre>`}</div>
    </div>` : html`<p class="muted">No backups yet. PandoraBox backs up pre-configured devices every 6 hours and right after a config-change trap.</p>`}
  </section>`;
}

const featureName = (n) => ({ hostname: "Hostname", "mgmt-vlan": "Management VLAN", "mgmt-ports": "Management ports",
  access: "Login and SSH", snmp: "SNMP", "mgmt-design": "Management network", role: "Role configuration" }[n] || n);

const diffView = (text) => html`<pre class="diff">${text ? text.split("\n").map((l) =>
  html`<span class="${l.startsWith("@@") ? "hunk" : l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : ""}">${l}\n</span>`) : "These two versions are identical."}</pre>`;

function pushTab(st) {
  return html`<div class="grid cols-dash">
    <section class="panel"><h2>Push config</h2>
      <p class="muted">Sent over SSH and saved. Lines that touch the reserved management ports, the management VLAN or PandoraBox's login are blocked unless you allow it.</p>
      <label class="field" for="push-text">Configuration lines</label>
      <textarea id="push-text" class="cli" rows="10" placeholder="interface Gi1/0/5&#10; switchport access vlan 20"></textarea>
      <div style="display:flex;gap:8px;align-items:center;margin-top:10px;flex-wrap:wrap">
        <button class="btn" data-act="dry">Show what changes</button><button class="btn primary" data-act="send">Push</button>
        <label class="check"><input type="checkbox" id="push-override"> Allow changes to management access</label></div>
      ${st.out ? html`<pre class="config" style="margin-top:12px">${st.out}</pre>` : ""}
    </section>
    <section class="panel"><h2>Sent before</h2>${pushList(st.pushes)}</section></div>`;
}
const pushList = (rows) => (rows.length ? rows.map((c) => html`<details style="padding:6px 0;border-bottom:1px solid var(--line)">
  <summary>${when(c.ts)}, ${c.method} <span class="muted">${c.result || ""}</span></summary><pre class="config">${c.text}</pre></details>`)
  : html`<p class="muted">Nothing sent to this device yet.</p>`);

function terminal(st) {
  const con = st.det.device.path === "console";
  return html`<section class="panel term-panel" id="term-panel"><div class="panel-head"><h2>Terminal</h2>
    <span class="muted">${con ? `Console ${st.det.device.console_port}` : `SSH to ${st.det.device.ip || "?"}`}</span>
    <span class="more term-tools">
      ${con ? html`<button class="btn small" data-act="break" title="Send a serial break (ROMMON, password recovery)">Send break</button>` : ""}
      <button class="btn small" data-act="ctrlc" title="Interrupt the running command">Ctrl+C</button>
      <button class="btn small" data-act="full">Full screen</button>
      <button class="btn small" data-act="connect">Reconnect</button></span></div>
    <div class="term" id="term"></div>
    <p class="muted term-hint">Keys go straight to the device: Tab completes, ? shows help, arrows recall history. Copy with Ctrl+Shift+C, paste with Ctrl+Shift+V.</p>
  </section>`;
}

function history(st) {
  return html`<div class="grid cols-dash">
    <section class="panel"><h2>Events</h2>${st.events.length ? html`<table class="table"><tbody>${st.events.map((e) =>
      html`<tr><td class="sub" style="width:170px">${when(e.ts)}</td><td>${e.actor}</td><td>${e.action}</td></tr>`)}</tbody></table>`
      : html`<p class="muted">No events yet.</p>`}</section>
    <section class="panel"><h2>Configuration sent</h2>${pushList(st.pushes)}</section></div>`;
}

// ---- actions ------------------------------------------------------------------------------------
async function fix(st) {
  const c = st.comp;
  const ok = await confirmDialog("Push this fix?", html`<p>These lines bring the device back to what PandoraBox intends. They may change the management ports and VLAN.</p>
    <pre class="config">${c.remediation.join("\n")}</pre>`, "Push fix");
  if (!ok) return;
  const r = await attempt(() => api.post(`/api/devices/${st.id}/remediate`, { confirm: true }));
  if (r) toast(r.result?.compliant ? "Fixed: the device is compliant again" : "Fix pushed, but some differences remain", r.result?.compliant ? "ok" : "error");
}

async function ack(problemId) {
  const r = await dialog({ title: "Acknowledge problem", body: html`<label class="field" for="ack-note">Note for the team (optional)</label><input id="ack-note" name="note" style="width:100%">`,
    actions: [{ label: "Cancel", value: false }, { label: "Acknowledge", value: true, kind: "primary" }] });
  if (r.value) await attempt(() => api.post(`/api/problems/${problemId}/ack`, { note: r.form.note || "" }), "Acknowledged");
}

async function push(st, dry, draw) {
  const text = st.root.querySelector("#push-text").value;
  const override = st.root.querySelector("#push-override").checked;
  if (!text.trim()) return toast("Type the configuration lines to send first.", "error");
  const r = await attempt(() => api.post(`/api/devices/${st.id}/config`, { text, dry_run: dry, override }));
  if (!r) return;
  if (r.blocked?.length && !r.diff && !r.output) st.out = `Blocked:\n${r.blocked.join("\n")}`;
  else st.out = r.diff ?? r.output ?? "";
  if (!dry && r.output != null) { toast("Pushed and saved", "ok"); st.pushes = await api.get(`/api/devices/${st.id}/configs`); }
  draw();
  st.root.querySelector("#push-text").value = text;
}

export function closeTerminal(st) {
  if (!st.term) return;
  st.term.ro.disconnect();
  st.term.ws.close();
  st.term.xterm.dispose();
  st.term = null;
}

function openTerminal(st) {
  const el = st.root.querySelector("#term");
  if (!el || !window.Terminal) return;
  closeTerminal(st);
  el.textContent = "";
  const xterm = new window.Terminal({
    fontSize: 14, lineHeight: 1.15, cursorBlink: true, scrollback: 10000,
    fontFamily: "'Atkinson Hyperlegible Mono', Consolas, ui-monospace, monospace",
    theme: { background: "#0f1418", foreground: "#d8e0e6", cursor: "#6fb2d9", selectionBackground: "#3a86b480" },
  });
  const fit = window.FitAddon ? new window.FitAddon.FitAddon() : null;
  if (fit) xterm.loadAddon(fit);
  xterm.open(el);
  fit?.fit();
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/term/${st.id}?cols=${xterm.cols}&rows=${xterm.rows}`);
  ws.binaryType = "arraybuffer";
  const send = (msg) => ws.readyState === 1 && ws.send(JSON.stringify(msg));
  ws.onmessage = (e) => xterm.write(typeof e.data === "string" ? e.data : new Uint8Array(e.data)); // xterm decodes UTF-8 itself
  ws.onclose = () => xterm.write("\r\n\x1b[2m[disconnected: press Reconnect]\x1b[0m\r\n");
  xterm.onData((d) => send({ data: d }));                       // every key, untouched: backspace, arrows, Tab, ?
  xterm.onResize(({ cols, rows }) => send({ resize: [cols, rows] }));
  xterm.attachCustomKeyEventHandler((e) => {                     // Ctrl+C stays an interrupt; Ctrl+Shift+C/V copy/paste
    if (e.type !== "keydown" || !e.ctrlKey || !e.shiftKey) return true;
    if (e.code === "KeyC") { navigator.clipboard?.writeText(xterm.getSelection()); return false; }
    if (e.code === "KeyV") { navigator.clipboard?.readText().then((t) => send({ data: t })); return false; }
    return true;
  });
  const ro = new ResizeObserver(() => { try { fit?.fit(); } catch { /* hidden */ } });
  ro.observe(el);
  xterm.focus();
  st.term = { ws, xterm, ro, send };
}
