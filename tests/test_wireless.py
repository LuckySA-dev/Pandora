"""AireOS wireless controllers and the APs that join them (pandora/aireos.py)."""
from conftest import add

from pandora import aireos, alloc, console, mgmt
from pandora.db import mask_secrets
from pandora.identify import parse_inventory, parse_sysdescr
from pandora.net.dhcp import is_cisco_ap, opt43_capwap

SYSINFO = """Manufacturer's Name.............................. Cisco Systems Inc.
Product Name..................................... Cisco Controller
Product Version.................................. 8.10.185.0
System Name...................................... WLC-LAB
"""
INVENTORY = 'NAME: "Chassis"    , DESCR: "Cisco 3504 Wireless Controller"\nPID: AIR-CT3504-K9, VID: V01, SN: FCW2235M0AB\n'
AP_SUMMARY = """Number of APs.................................... 2

AP Name             Slots  AP Model              Ethernet MAC       Location          Country     IP Address       Clients
------------------  -----  --------------------  -----------------  ----------------  ----------  ---------------  --------
AP00a2.eeb1.1234     2     AIR-AP2802I-E-K9      00:a2:ee:b1:12:34  default location  TH          10.99.0.120       0
lab-ap-01            2     C9120AXI-E            00:a2:ee:b1:56:78  room 2            TH          10.99.0.15        3
"""


def test_identifies_an_aireos_controller():
    assert parse_sysdescr("Cisco Controller") == {"os_type": "aireos"}
    assert aireos.parse_sysinfo(SYSINFO) == {"os_type": "aireos", "version": "8.10.185.0", "hostname": "WLC-LAB"}
    assert parse_inventory(INVENTORY) == {"pid": "AIR-CT3504-K9", "serial": "FCW2235M0AB"}
    assert alloc.model_kind("AIR-CT3504-K9") == "wireless_controller"
    assert alloc.model_kind("AIR-AP2802I-E-K9") == "access_point" and alloc.model_kind("C9120AXI-E") == "access_point"
    assert alloc.model_kind("WS-C2960X-24PD-L") == "switch"


def test_found_aireos_becomes_a_wireless_controller_but_a_chosen_role_stays(ctx):
    d = ctx.db.upsert(ip="10.99.0.5", os_type="aireos")
    assert d["role"] == "wireless_controller" and d["state"] == "identified"
    ctx.db.x("UPDATE devices SET role='router_edge' WHERE id=?", d["id"])
    assert ctx.db.upsert(ip="10.99.0.5", os_type="aireos")["role"] == "router_edge"  # the user's choice wins


def test_aireos_refusals_are_errors_known_notes_are_not():
    assert aireos.refused("config sysname x", "(Cisco Controller) >") is None
    assert aireos.refused("config sysnam x", "Incorrect usage. Use the '?' or <TAB> key to list commands.")
    assert aireos.refused("config mgmtuser add pandora pw read-write", "User already exists") is None
    assert aireos.refused("config snmp community delete public", "Community does not exist") is None
    # "already exists" is only fine where the command means "make sure it exists"
    assert aireos.refused("config wlan create 1 a a", "WLAN identifier already exists")
    assert aireos.refused("config interface address management 1.2.3.4 255.0.0.0 1.1.1.1", "Request failed!")


def test_send_lines_saves_only_when_nothing_was_refused():
    class Conn:
        def __init__(self, replies):
            self.replies, self.sent, self.saved = replies, [], False

        def send_command_timing(self, cmd, **kw):
            self.sent.append(cmd)
            return self.replies.get(cmd, "(Cisco Controller) >")

        def set_base_prompt(self):
            return "(a) >"

        def save_config(self):
            self.saved = True
            return "Configuration Saved!"

    ok = Conn({})
    assert "%" not in aireos.send_lines(ok, ["config sysname a", "", "! note", "config network ssh enable"])
    assert ok.sent == ["config sysname a", "config network ssh enable"] and ok.saved
    bad = Conn({"config mgmtuser password pandora Secret99": "Error: password too short"})
    out = aireos.send_lines(bad, ["config mgmtuser password pandora Secret99"])
    assert "% Invalid (AireOS)" in out and not bad.saved
    assert "Secret99" not in out  # the note never carries the password


def test_aireos_secrets_are_masked():
    text = mask_secrets("config mgmtuser add pandora Adm1nPass! read-write\n"
                        "config snmp v3user create pandora readwrite hmacsha aescfb128 AuthKey123 PrivKey123\n"
                        "config wlan security wpa akm psk set-key ascii Wifi-Key-1 1\n")
    assert "Adm1nPass" not in text and "AuthKey123" not in text and "Wifi-Key-1" not in text
    assert "config mgmtuser add pandora <secret hidden>" in text


def test_controller_config_and_compliance(ctx):
    d = ctx.db.upsert(ip="10.99.0.5", os_type="aireos", pid="AIR-CT3504-K9")
    text, problems, a = ctx.render(d["id"])
    assert problems == [] and a["reserved_ports"] == []
    assert f"config sysname {a['hostname']}" in text and a["hostname"].startswith("lab-wlc-")
    assert f"config interface address management {a['mgmt_ip']} 255.255.255.0 10.99.0.1" in text
    assert "config network telnet disable" in text and "aescfb128 AuthKey123 PrivKey123" in text
    running = "\n".join(ln for ln in mask_secrets(text).splitlines() if "sysname" not in ln) + "\nconfig sysname other\n"
    res = aireos.compare(mask_secrets(text), running)
    assert not res["compliant"] and res["remediation"] == [f"config sysname {a['hostname']}"]
    assert [f["name"] for f in res["features"] if not f["compliant"]] == ["hostname"]
    assert aireos.compare(mask_secrets(text), mask_secrets(text))["compliant"]
    # an IOS role on a controller is refused before anything is sent
    ctx.db.x("UPDATE devices SET role='switch_access' WHERE id=?", d["id"])
    assert any("wireless controller" in p for p in ctx.render(d["id"])[1])


def test_guard_keeps_pandoraboxs_way_into_a_controller():
    g = lambda line: alloc.guard([line], [], 99, ["pandora"])  # noqa: E731
    assert g("config network ssh disable") and g("config mgmtuser delete pandora")
    assert g("config interface address management 10.0.0.9 255.255.255.0 10.0.0.1") and g("reset system")
    assert g("config snmp v3user delete pandora")
    assert not g("config snmp v3user delete default") and not g("config wlan create 2 GUEST GUEST")


def test_ap_summary_columns_survive_spaces():
    aps = aireos.parse_ap_summary(AP_SUMMARY)
    assert aps[0] == {"name": "AP00a2.eeb1.1234", "model": "AIR-AP2802I-E-K9", "mac": "00:a2:ee:b1:12:34",
                      "ip": "10.99.0.120", "location": "default location"}
    assert aps[1]["name"] == "lab-ap-01" and aps[1]["ip"] == "10.99.0.15"
    assert aireos.parse_ap_summary("Number of APs.......... 0\n") == []
    assert aireos.ap_lines("AP1", "lab-ap-01", "10.99.0.15", "255.255.255.0", "10.99.0.1") == [
        "config ap name lab-ap-01 AP1", "config ap static-ip enable lab-ap-01 10.99.0.15 255.255.255.0 10.99.0.1"]
    try:  # the AP's own name comes from the network: it must not carry a second command
        aireos.ap_lines("AP1\nreset system", "x", "1.1.1.1", "255.0.0.0", "1.1.1.1")
        raise AssertionError("accepted")
    except ValueError:
        pass


def _wlc(ctx):
    w = ctx.db.upsert(ip="10.99.0.5", os_type="aireos", pid="AIR-CT3504-K9", hostname="lab-wlc-01")
    ctx.db.set_state(w["id"], "provisioned")
    return ctx.db.device(w["id"])


def test_dhcp_sends_only_selected_aps_to_the_controller(ctx):
    assert is_cisco_ap("Cisco AP c2800") and is_cisco_ap("Airespace.AP1200") and not is_cisco_ap("ciscopnp")
    assert opt43_capwap(["10.99.0.5", "10.99.0.6"]) == bytes([0xF1, 8, 10, 99, 0, 5, 10, 99, 0, 6])
    assert ctx.dhcp_decide("00:a2:ee:b1:12:34", {"vendor_class": "Cisco AP c2800"}, "10.99.0.120") is None
    ap = ctx.db.find(mac="00:a2:ee:b1:12:34")
    assert ap["role"] == "access_point" and ap["path"] == "capwap"
    _, problems, _ = ctx.render(ap["id"])
    assert problems == ["no wireless controller is provisioned yet: onboard the controller first"]
    w = _wlc(ctx)
    assert ctx.queue([ap["id"]])[0]["queued"] and ctx.db.device(ap["id"])["state"] == "queued"
    assert ctx.dhcp_decide("00:a2:ee:b1:12:34", {"vendor_class": "Cisco AP c2800"}, "10.99.0.120") == {
        43: opt43_capwap([w["ip"]])}


def test_scan_names_and_addresses_a_selected_ap_then_follows_it(ctx, monkeypatch):
    w = _wlc(ctx)
    ctx.dhcp_decide("00:a2:ee:b1:12:34", {"vendor_class": "Cisco AP c2800"}, "10.99.0.120")
    ap = ctx.db.find(mac="00:a2:ee:b1:12:34")
    ctx.queue([ap["id"]])
    a = alloc.allocate(ctx.db, ctx.cfg, ap["id"])
    show, sent = {"text": AP_SUMMARY}, []
    monkeypatch.setattr(ctx, "ssh_command", lambda dev, cmd: show["text"])
    monkeypatch.setattr(ctx, "ssh_config", lambda dev, lines: sent.extend(lines) or "")
    aireos.scan_aps(ctx, w)
    assert sent == aireos.ap_lines("AP00a2.eeb1.1234", a["hostname"], a["mgmt_ip"], "255.255.255.0", "10.99.0.1")
    assert ctx.db.device(ap["id"])["state"] == "provisioning"
    other = ctx.db.find(mac="00:a2:ee:b1:56:78")  # joined on its own: added, never touched
    assert other["role"] == "access_point" and other["state"] == "identified" and other["pid"] == "C9120AXI-E"
    show["text"] = AP_SUMMARY.replace("AP00a2.eeb1.1234", a["hostname"].ljust(16)).replace(
        "10.99.0.120", a["mgmt_ip"].ljust(11))
    sent.clear()
    aireos.scan_aps(ctx, w)
    d = ctx.db.device(ap["id"])
    assert sent == [] and d["state"] == "provisioned" and d["ip"] == a["mgmt_ip"] and d["hostname"] == a["hostname"]
    aireos.scan_aps(ctx, w)
    assert ctx.db.device(ap["id"])["reach"] == "online"
    show["text"] = "Number of APs.......... 0\n"
    aireos.scan_aps(ctx, w)
    assert ctx.db.device(ap["id"])["reach"] == "offline"


class FakeConsole:
    """Replays a factory controller's wizard: each answer brings the next question."""

    def __init__(self, questions):
        self.q, self.answers = list(questions), []

    def read(self, quiet=1.0, limit=30.0):
        return ""

    def send(self, line, quiet=1.0):
        self.answers.append(line)
        return self.q.pop(0) if self.q else ""


WIZARD = ["System Name [Cisco_b1:12:34] (31 characters max):", "Enter Administrative User Name (24 characters max):",
          "Enter Administrative Password (3 to 24 characters):", "Re-enter Administrative Password                 :",
          "Management Interface IP Address: ", "Management Interface Netmask: ",
          "Configuration correct? If yes, system will save it and reset. [yes][NO]:", "Configuration saved!\nResetting system"]


def test_wizard_is_answered_and_unknown_questions_stop_it():
    values = {"hostname": "lab-wlc-01", "admin_user": "pandora", "admin_password": "Adm1nPass!",
              "mgmt_ip": "10.99.0.10", "netmask": "255.255.255.0"}
    first = "Welcome to the Cisco Wizard Configuration Tool\nWould you like to terminate autoinstall? [yes]:"
    con = FakeConsole(WIZARD)
    ok, note = aireos.run_wizard(con, values, first=first)
    assert ok, note
    assert con.answers == ["yes", "lab-wlc-01", "pandora", "Adm1nPass!", "Adm1nPass!", "10.99.0.10",
                           "255.255.255.0", "yes"]
    ok, note = aireos.run_wizard(FakeConsole([]), values, first="Enable Fancy Mode [YES][no]:")
    assert not ok and "Enable Fancy Mode" in note
    ok, note = aireos.run_wizard(FakeConsole(["System Name [Cisco_1] (31 characters max):"]), values,
                                 first="System Name [Cisco_1] (31 characters max):")
    assert not ok and "asked again" in note  # the name was refused: nothing guessed


def test_console_tells_an_aireos_wizard_from_ios():
    assert console.classify("Cisco Wizard Configuration Tool\nWould you like to terminate autoinstall? [yes]:") == "wizard"
    assert console.classify("\nSystem Name [Cisco_b1:12:34] (31 characters max):") == "wizard"
    assert console.classify("--- System Configuration Dialog ---\nWould you like to terminate autoinstall? [yes]:") \
        == "autoinstall"  # IOS's question, no AireOS banner: still IOS
    assert console.classify("\n(Cisco Controller) >") == "aireos"
    assert console.classify("\n(Cisco Controller)\nUser:") == "login"
    assert console.classify("\nSwitch>") == "user"


def test_management_design_leaves_wireless_out(ctx):
    w = _wlc(ctx)
    sw = add(ctx, 7)
    p = mgmt.plan(ctx, [{"backbone": sw["id"], "vlan": 10, "subnet": "10.10.0.0/24"}], {str(w["id"]): sw["id"]}, [])
    assert any("is wireless" in x for x in p["problems"])
