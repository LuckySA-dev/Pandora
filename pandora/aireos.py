"""Cisco AireOS wireless controllers (3504, 5520, 8540, vWLC) and the access points that join them.

AireOS is not IOS: no enable, no config mode (every command starts with `config`), `save config` asks (y/n), its
refusals are plain sentences ("Incorrect usage...", "Request failed...") instead of `%` lines, and its backup is
`show run-config commands`. A factory controller runs a setup wizard on its console instead of IOS's dialog.

Access points are not configured one by one: an AP asks DHCP, learns the controller from option 43 and joins it over
CAPWAP; the controller holds its config. PandoraBox names it and gives it its management address through the
controller (`config ap name`, `config ap static-ip`), like it gives every other box a name and an address.
"""
import logging
import re
import threading
import time

log = logging.getLogger("pandora.aireos")

# ---- facts ------------------------------------------------------------------------------------
_MARK = re.compile(r"Cisco Controller|Cisco Wizard Configuration Tool|Wireless (LAN )?Controller|AIR-CT", re.I)


def is_aireos(text: str) -> bool:
    """sysDescr ("Cisco Controller"), `show sysinfo`, `show inventory` or the console of a factory box."""
    return bool(_MARK.search(text or ""))


def _dots(text: str, label: str) -> str | None:
    """AireOS prints `Label............ value`."""
    m = re.search(rf"^{re.escape(label)}\.*\s+(\S.*?)\s*$", text, re.M)
    return m.group(1) if m else None


def parse_sysinfo(text: str) -> dict:
    out = {}
    if is_aireos(text) or _dots(text, "Product Version"):
        out["os_type"] = "aireos"
    if v := _dots(text, "Product Version"):
        out["version"] = v
    if n := _dots(text, "System Name"):
        out["hostname"] = n
    return out


# ---- talking to it ----------------------------------------------------------------------------
# A command refused: AireOS answers with a sentence and no `%`. Fail closed: these words anywhere in the reply.
_REFUSED = re.compile(r"incorrect (usage|input)|invalid|request failed|error|failed|not allowed|cannot|unable|"
                      r"does not exist|already exists|not found|denied", re.I)
# ... except where the reply only says the box already is (or never was) the way the command wants it
_FINE = [(re.compile(r"^config mgmtuser add "), re.compile(r"already exists", re.I)),
         (re.compile(r"^config snmp v3user create "), re.compile(r"already exists", re.I)),
         (re.compile(r"^config snmp (v3user|community) delete "), re.compile(r"does not exist|not found", re.I))]


def refused(cmd: str, reply: str) -> str | None:
    """Why AireOS refused this command, from its reply (None = taken)."""
    lines = [ln.strip() for ln in reply.splitlines() if ln.strip() and ln.strip() != cmd.strip()]
    bad = [ln for ln in lines if _REFUSED.search(ln) and not re.match(r"^\(.*\)\s*>", ln)]
    if not bad:
        return None
    if any(c.match(cmd) and all(ok.search(ln) for ln in bad) for c, ok in _FINE):
        return None
    return bad[0]


def send_lines(conn, lines: list[str]) -> str:
    """One command at a time (AireOS answers each on its own), then `save config`. A refused command comes back
    as a `% Invalid (AireOS): ...` line, so every caller's existing `%` check sees it, and the config is then not
    saved (the controller boots as it was)."""
    out, errors = [], []
    for ln in (x.strip() for x in lines):
        if not ln or ln.startswith(("!", "#")):
            continue
        reply = conn.send_command_timing(ln, strip_prompt=False, strip_command=False, read_timeout=60)
        out.append(reply)
        if why := refused(ln, reply):
            errors.append(f"% Invalid (AireOS): {_no_secret(ln)} -> {why}")
    if not errors:
        conn.set_base_prompt()  # `config sysname` changed the prompt: `save config` would wait for the old one
        out.append(conn.save_config())
    return "\n".join(out + errors)


def _no_secret(cmd: str) -> str:
    """Error notes are shown and logged: never with the password or key that was in the command."""
    from .db import mask_secrets
    return mask_secrets(cmd)


_PROMPT = re.compile(r"\)\s*>\s*$")


def _last(text: str) -> str:
    lines = [ln.strip() for ln in text.replace("\r", "\n").split("\n") if ln.strip()]
    return lines[-1] if lines else ""


def console_login(con, creds: dict | None, steps=8) -> bool:
    """From whatever a configured controller's console shows to its `(name) >` prompt. False = needs a login."""
    text, tries = con.send("", 2), 0
    for _ in range(steps):
        last = _last(text)
        if _PROMPT.search(last):
            con.send("config paging disable", 1)
            return True
        if re.match(r"^user\s*:$", last, re.I):
            if not creds:
                return False
            tries += 1
            if tries > 2:
                raise RuntimeError("the controller's console refused the login")
            text = con.send(creds["username"], 2)
        elif re.match(r"^password\s*:$", last, re.I):
            if not creds:
                return False
            text = con.send(creds["password"], 3)
        else:
            text = con.send("", 2)
    raise RuntimeError(f"no AireOS prompt on the console (last line {last!r})")


def console_paste(con, lines: list[str]) -> list[str]:
    """Like send_lines, over the console: one command at a time, and saved only when none was refused."""
    errors = []
    for ln in (x.strip() for x in lines):
        if not ln or ln.startswith(("!", "#")):
            continue
        if why := refused(ln, con.send(ln, 1)):
            errors.append(f"{_no_secret(ln)} -> {why}")
    if not errors and "(y/n)" in con.send("save config", 2):
        con.send("y", 10)
    return errors


# ---- compliance -------------------------------------------------------------------------------
# Never shown back by `show run-config commands`, or only masked: compared by their first words only.
_PREFIX = [re.compile(r"^(config mgmtuser add \S+)"), re.compile(r"^(config snmp v3user create \S+)")]
_SKIP = re.compile(r"^config (mgmtuser password|snmp (v3user|community) delete)\b")


def _norm(line: str) -> str | None:
    line = re.sub(r"\s+", " ", line.strip())
    if not line.startswith("config ") or _SKIP.match(line):
        return None
    for rx in _PREFIX:
        if m := rx.match(line):
            return m.group(1)
    return line


_FEATURE = [("hostname", r"^config sysname "), ("mgmt-vlan", r"^config interface "),
            ("access", r"^config (mgmtuser|network (ssh|telnet))"), ("snmp", r"^config snmp ")]


def compare(intended: str, running: str) -> dict:
    """Same result shape as compliance.compare. AireOS config is a flat list of `config` commands, each one
    idempotent, so: every intended command must be in the running list, and the fix is to send the missing ones."""
    have = {n for ln in running.splitlines() if (n := _norm(ln))}
    feats, remediation = {}, []
    for raw in intended.splitlines():
        n = _norm(raw)
        if n is None:
            continue
        name = next((f for f, rx in _FEATURE if re.match(rx, n)), "role")
        f = feats.setdefault(name, {"name": name, "missing": [], "extra": []})
        if n not in have:
            f["missing"].append(n)
            if not any(rx.match(n) for rx in _PREFIX):  # a user/key line alone would be wrong: no secret in it
                remediation.append(raw.strip())
    for f in feats.values():
        f["compliant"] = not f["missing"]
    return {"compliant": all(f["compliant"] for f in feats.values()), "features": list(feats.values()),
            "remediation": remediation}


# ---- access points ----------------------------------------------------------------------------
def parse_ap_summary(text: str) -> list[dict]:
    """`show ap summary` -> [{name, model, mac, ip, location}]. Columns are cut where the dashes under the header
    are, so a location with spaces ("default location") stays one field."""
    lines = text.replace("\r", "").split("\n")
    for i, ln in enumerate(lines[:-1]):
        if "AP Name" in ln and "IP Address" in ln and re.match(r"^-+(\s+-+)+\s*$", lines[i + 1]):
            starts = [m.start() for m in re.finditer(r"-+", lines[i + 1])]
            spans = list(zip(starts, starts[1:] + [None], strict=True))
            head = [ln[a:b].strip() for a, b in spans]
            out = []
            for row in lines[i + 2:]:
                if not row.strip() or row.lstrip().startswith(("(", "Number of")):
                    break
                cell = dict(zip(head, (row[a:b].strip() for a, b in spans), strict=True))
                mac = (cell.get("Ethernet MAC") or "").lower().replace("-", ":")
                if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
                    out.append({"name": cell.get("AP Name", ""), "model": cell.get("AP Model", ""), "mac": mac,
                                "ip": cell.get("IP Address", ""), "location": cell.get("Location", "")})
            return out
    return []


_AP_NAME = re.compile(r"^[\w.-]{1,32}$")  # what `config ap name` takes; the AP's own name comes from the AP


def ap_lines(current: str, name: str, ip: str, netmask: str, gateway: str) -> list[str]:
    """The controller commands that make a joined AP ours: its name, then its management address (the AP restarts
    its CAPWAP session on the new address)."""
    if not _AP_NAME.match(current) or not _AP_NAME.match(name):
        raise ValueError(f"AP name {current!r} / {name!r} is not one `config ap name` takes")
    return [f"config ap name {name} {current}", f"config ap static-ip enable {name} {ip} {netmask} {gateway}"]


_SCANNING: dict[int, threading.Lock] = {}


def scan_aps(ctx, wlc: dict) -> list[dict]:
    """Which APs have joined this controller (`show ap summary`, every 30 s from monitor.wlcs_forever):
    - an AP PandoraBox doesn't know yet is added (role access point, seen joined; nothing is changed on it);
    - a selected AP gets its name and management address through the controller, then is provisioned once it
      shows up again with both;
    - a provisioned AP is online while it is joined, offline when it left.
    One scan per controller at a time: two at once (the 30 s loop and "Read AP list now") both renamed the same AP,
    the second with the name the first had just replaced (simulated lab: the AP ended up failed)."""
    with _SCANNING.setdefault(wlc["id"], threading.Lock()):
        return _scan(ctx, wlc)


def _scan(ctx, wlc: dict) -> list[dict]:
    from . import alerts, alloc
    aps = parse_ap_summary(ctx.ssh_command(wlc, "show ap summary"))
    now, seen = time.time(), set()
    for ap in aps:
        dev = ctx.db.find(mac=ap["mac"])
        if not dev:
            dev = ctx.db.upsert(mac=ap["mac"], source="wlc", role="access_point", path="capwap")
        seen.add(dev["id"])
        if dev["role"] != "access_point":
            continue  # someone made it something else: not ours to touch
        if not dev["pid"] and ap["model"]:
            dev = ctx.db.update(dev["id"], pid=ap["model"])
        ctx.db.set_vars(dev["id"], {**ctx.db.vars(dev["id"]), "wlc": wlc["id"], "ap_name": ap["name"],
                                     "ap_ip": ap["ip"]})
        if dev["state"] == "discovered":
            dev = ctx.db.set_state(dev["id"], "identified", f"joined {wlc['hostname']} as {ap['name']}: select it to "
                                                             "give it its name and address")
        elif dev["state"] in ("queued", "provisioning"):
            a = alloc.allocate(ctx.db, ctx.cfg, dev["id"])
            if ap["name"] == a["hostname"] and ap["ip"] == a["mgmt_ip"]:
                ctx.finish(dev["id"], "capwap", True, f"joined {wlc['hostname']} as {ap['name']} on {ap['ip']}")
            elif dev["state"] == "queued":
                gateway = ctx.cfg["mgmt_gateway"] or ctx.cfg["server_ip"]
                lines = ap_lines(ap["name"], a["hostname"], a["mgmt_ip"], ctx.cfg["netmask"], gateway)
                out = ctx.ssh_config(wlc, lines)
                if bad := [ln for ln in out.splitlines() if ln.startswith("%")]:
                    ctx.finish(dev["id"], "capwap", False, "; ".join(bad))
                else:
                    ctx.db.save_config(dev["id"], "capwap", "\n".join(lines), f"sent to {wlc['hostname']}")
                    ctx.db.set_state(dev["id"], "provisioning", f"named {a['hostname']} on {wlc['hostname']}, moving "
                                                                f"to {a['mgmt_ip']}: the AP rejoins in a minute")
        elif dev["state"] == "provisioned":
            was = dev["reach"]
            ctx.db.set_reach(dev["id"], "online", now)
            if was == "offline":
                alerts.resolve(ctx, dev["id"], "unreachable")
        ctx.emit("device", ctx.db.device(dev["id"]))
    for d in ctx.db.devices():
        if (d["role"] == "access_point" and d["state"] == "provisioned" and d["id"] not in seen
                and ctx.db.vars(d["id"]).get("wlc") == wlc["id"] and d["reach"] != "offline"):
            ctx.db.set_reach(d["id"], "offline")
            alerts.raise_(ctx, d["id"], "unreachable", ctx.cfg.get("offline_severity", "info"),
                          f"Not joined to {wlc['hostname']} any more")
            ctx.emit("device", ctx.db.device(d["id"]))
    return aps


# ---- the setup wizard of a factory controller (console) ----------------------------------------
# (prompt regex, answer: a key of the values dict, or the literal answer). AireOS 8.x asks roughly in this order.
WIZARD = [
    (r"terminate autoinstall\?", "yes"),
    (r"^System Name \[", "hostname"),
    (r"^Enter Administrative User Name", "admin_user"),
    (r"^(Enter|Re-enter) Administrative Password", "admin_password"),
    (r"Link Aggregation \(LAG\)", "no"),
    (r"^Service Interface IP Address Configuration", "DHCP"),
    (r"^Management Interface IP Address", "mgmt_ip"),
    (r"^Management Interface Netmask", "netmask"),
    (r"^Management Interface Default Router", "gateway"),
    (r"^Management Interface VLAN Identifier", "0"),
    (r"^Management Interface Port Num", "wlc_port"),
    (r"^Management Interface DHCP Server IP Address", "server_ip"),
    (r"^Enable HA", "no"),
    (r"^Virtual Gateway IP Address", "192.0.2.1"),
    (r"^Multicast IP Address", "239.1.1.1"),
    (r"^Mobility/RF Group Name", "PANDORA"),
    (r"^Network Name \(SSID\)", "wlc_ssid"),
    (r"DHCP Bridging Mode", "no"),
    (r"^Allow Static IP Addresses", "yes"),
    (r"^Configure a RADIUS Server now", "no"),
    (r"^Enter Country Code", "wlc_country"),
    (r"^Enable 802\.11[abg] Network", "yes"),
    (r"^Enable Auto-RF", "yes"),
    (r"^Configure a NTP server now", "no"),
    (r"^Configure the system time now", "no"),
    (r"IPv6 parameters", "no"),
    (r"^Configuration correct\?", "yes"),
]
_WIZARD = [(re.compile(rx, re.I), key) for rx, key in WIZARD]
_DONE = re.compile(r"Configuration saved|Resetting system|System will now restart", re.I)


def wizard_prompt(text: str) -> str | None:
    """The question the wizard is waiting on (its last line), or None while it is still printing."""
    lines = [ln.strip() for ln in text.replace("\r", "\n").split("\n") if ln.strip()]
    last = lines[-1] if lines else ""
    return last if re.search(r"(:|\]|\?)\s*$", last) and not re.search(r"\)\s*>\s*$", last) else None


def wizard_answer(prompt: str, values: dict) -> str | None:
    for rx, key in _WIZARD:
        if rx.search(prompt):
            return str(values.get(key, key))
    return None


def run_wizard(con, values: dict, timeout=900, first="") -> tuple[bool, str]:
    """Answer the factory wizard on the console. An unknown question, or the same one again (a password the image
    didn't take, a name too long), stops here with that question: nothing is guessed. Returns (ok, note)."""
    end, asked, text = time.time() + timeout, {}, first or con.read(quiet=2, limit=10)
    while time.time() < end:
        if _DONE.search(text):
            return True, "setup wizard answered; the controller saved its config and restarts"
        q = wizard_prompt(text)
        if q is None:
            text += con.read(quiet=2, limit=20)
            continue
        ans = wizard_answer(q, values)
        if ans is None:
            return False, (f"the setup wizard asked something PandoraBox doesn't know: {q!r}. Answer it in the "
                           "console terminal, then onboard the controller over SSH")
        key = q.split("[")[0].split("(")[0].strip()
        asked[key] = asked.get(key, 0) + 1
        if asked[key] > 1:
            return False, f"the setup wizard asked again: {q!r} (it refused the answer)"
        text = con.send(ans, 2)
    return False, "the setup wizard did not finish in time"
