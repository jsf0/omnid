#!/usr/bin/env python3
"""Exercise every Omnid.Cfg typed field through native OpenBSD validators.

Run as root on the dedicated OpenBSD target after installing the audited build.
The test loads candidates and runs `omnid check`; it never commits.  The
caller should still snapshot/restore the candidate around this process.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

OMNID = "/usr/local/bin/omnid"
COMMITTED = Path("/var/omnid/committed.conf")
SECRETS = Path("/var/omnid/secrets")
SOURCE = Path(__file__).resolve().parents[1] / "src" / "omnid-cfg.ads"

RECORDS = {
    "Management_T",
    "Firewall_T",
    "Wireless_Cfg_T",
    "Iface_T",
    "Unbound_Section_T",
    "Static_Route_T",
    "Routing_T",
    "Dhcpd_Subnet_T",
    "Dhcpd_Host_T",
    "Iked_Policy_T",
    "Iked_Section_T",
    "Dhcpd_Section_T",
    "Bgpd_Policy_T",
    "Bgpd_Neighbor_T",
    "Bgpd_Section_T",
    "Wg_Peer_T",
    "Wg_Section_T",
    "Config_T",
}

GROUPS = {
    "management": [
        "Config_T.Management",
        "Management_T.Protect",
        "Management_T.Ports",
        "Management_T.Nets",
    ],
    "firewall": ["Config_T.Firewall", "Firewall_T.Rules", "Firewall_T.Tables"],
    "interfaces": [
        "Config_T.Interfaces",
        "Iface_T.Dhcp",
        "Iface_T.Create",
        "Iface_T.Ips",
        "Iface_T.Description",
        "Iface_T.Mtu",
        "Iface_T.Up",
        "Iface_T.Strict",
        "Iface_T.Wireless",
    ],
    "wireless": [
        "Wireless_Cfg_T.Nwid",
        "Wireless_Cfg_T.Wpakey",
        "Wireless_Cfg_T.Wpakey_File",
        "Wireless_Cfg_T.Chan",
        "Wireless_Cfg_T.Mode",
        "Wireless_Cfg_T.Hostap",
    ],
    "routing": [
        "Config_T.Routing",
        "Routing_T.Static_Routes",
        "Static_Route_T.Gateway",
        "Static_Route_T.Ifn",
    ],
    "unbound": [
        "Config_T.Unbound",
        "Unbound_Section_T.Enabled",
        "Unbound_Section_T.Dnssec",
        "Unbound_Section_T.Tls_Upstream",
        "Unbound_Section_T.Listen",
        "Unbound_Section_T.Access_Nets",
        "Unbound_Section_T.Forwarders",
        "Unbound_Section_T.Records",
    ],
    "unbound_native": [
        "Unbound_Section_T.Mode_Native",
        "Unbound_Section_T.Native_Config",
    ],
    "unbound_resources": [
        "Unbound_Section_T.Native_Resources",
    ],
    "unbound_files": [
        "Unbound_Section_T.Native_Files",
    ],
    "dhcpd": [
        "Config_T.Dhcpd",
        "Dhcpd_Section_T.Enabled",
        "Dhcpd_Section_T.Listen",
        "Dhcpd_Section_T.Domain",
        "Dhcpd_Section_T.Dns",
        "Dhcpd_Section_T.Default_Lease",
        "Dhcpd_Section_T.Max_Lease",
        "Dhcpd_Section_T.Subnets",
        "Dhcpd_Section_T.Hosts",
        "Dhcpd_Subnet_T.Router",
        "Dhcpd_Subnet_T.Dns",
        "Dhcpd_Subnet_T.Range_Pair",
        "Dhcpd_Subnet_T.Shared",
        "Dhcpd_Host_T.Mac",
        "Dhcpd_Host_T.Address",
    ],
    "iked": [
        "Config_T.Iked",
        "Iked_Section_T.Enabled",
        "Iked_Section_T.Globals",
        "Iked_Section_T.Policies",
        "Iked_Policy_T.Name",
        "Iked_Policy_T.Proto",
        "Iked_Policy_T.From_Sel",
        "Iked_Policy_T.To_Sel",
        "Iked_Policy_T.Local",
        "Iked_Policy_T.Peer",
        "Iked_Policy_T.Srcid",
        "Iked_Policy_T.Dstid",
        "Iked_Policy_T.Psk_File",
        "Iked_Policy_T.Extra",
    ],
    "bgpd": [
        "Config_T.Bgpd",
        "Bgpd_Section_T.Enabled",
        "Bgpd_Section_T.Router_Id",
        "Bgpd_Section_T.Local_As",
        "Bgpd_Section_T.Fib_Update",
        "Bgpd_Section_T.Neighbors",
        "Bgpd_Section_T.Networks",
        "Bgpd_Section_T.Policy",
        "Bgpd_Neighbor_T.Remote",
        "Bgpd_Neighbor_T.Remote_As",
        "Bgpd_Neighbor_T.Description",
        "Bgpd_Neighbor_T.Md5_Key_File",
        "Bgpd_Neighbor_T.Md5_Password_File",
        "Bgpd_Neighbor_T.Multihop",
        "Bgpd_Neighbor_T.Local_Address",
        "Bgpd_Neighbor_T.Route_Reflector",
        "Bgpd_Neighbor_T.Cluster_Id",
        "Bgpd_Neighbor_T.Extra",
        "Bgpd_Policy_T.Defines",
        "Bgpd_Policy_T.Rules",
    ],
    "bgpd_native": [
        "Bgpd_Section_T.Mode_Native",
        "Bgpd_Section_T.Native_Config",
    ],
    "bgpd_resources": [
        "Bgpd_Section_T.Native_Resources",
    ],
    "wireguard": [
        "Config_T.Wireguard",
        "Wg_Section_T.Private_Key",
        "Wg_Section_T.Private_Key_File",
        "Wg_Section_T.Listen_Port",
        "Wg_Section_T.Strict",
        "Wg_Section_T.Peers",
        "Wg_Peer_T.Public_Key",
        "Wg_Peer_T.Allowed_Ips",
        "Wg_Peer_T.Endpoint",
        "Wg_Peer_T.Preshared_Key",
        "Wg_Peer_T.Preshared_Key_File",
        "Wg_Peer_T.Keepalive",
        "Wg_Peer_T.Description",
    ],
    "sysctl": ["Config_T.Sysctl"],
}

CASES = []
COVERED = set()


def add(name, toml, groups=(), expect="ok", reject_contains=""):
    CASES.append(
        {
            "name": name,
            "toml": toml.strip() + "\n",
            "expect": expect,
            "reject_contains": reject_contains,
        }
    )
    for group in groups:
        COVERED.update(GROUPS[group])


def source_fields():
    text = SOURCE.read_text()
    found = set()
    for match in re.finditer(
        r"type\s+(\w+)\s+is\s+record\s+(.*?)\s+end\s+record\s*;", text, re.DOTALL
    ):
        record, body = match.groups()
        if record not in RECORDS:
            continue
        for line in body.splitlines():
            field = re.match(r"\s*(\w+)\s*:", line)
            if not field:
                continue
            name = field.group(1)
            if name == "Present" or name.endswith("_Present"):
                continue
            found.add(record + "." + name)
    return found


def run(args, input_text=None, timeout=45):
    return subprocess.run(
        args,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def random_key():
    result = run(["openssl", "rand", "-base64", "32"])
    if result.returncode != 0 or len(result.stdout.strip()) != 44:
        raise RuntimeError("could not generate a WireGuard test key")
    return result.stdout.strip()


def build_cases(secret):
    add(
        "management-pf-full",
        r"""
[management]
protect = true
ports = [1, 22, 65535]
nets = ["0.0.0.0/0", "::/0"]

[firewall]
rules = [
  "syntax_audit_net = \"10.10.0.0/24\"",
  "set optimization normal",
  "block return in all",
  "block log all",
  "pass out keep state",
  "match out on egress inet from $syntax_audit_net to any nat-to (egress)",
]

[firewall.tables]
syntax_audit = ["10.10.0.0/24", "192.0.2.1"]
""",
        ("management", "firewall"),
    )

    add(
        "management-unprotected-empty",
        r"""
[management]
protect = false
ports = []
nets = []

[firewall]
rules = ["block all", "pass out keep state"]
""",
    )

    add(
        "management-protected-empty-nets-rejected",
        r"""
[management]
protect = true
ports = [22]
nets = []

[firewall]
rules = ["pass out keep state"]
""",
        expect="load_reject",
        reject_contains="no nets configured",
    )

    add(
        "interfaces-full",
        r"""
[interfaces.lo61]
ips = ["127.0.61.1/32", "10.61.0.1/24"]
description = "native syntax audit interface"
mtu = 1500
up = false
strict = true
create = true
dhcp = false

[interfaces.vether61]
ips = []
up = true
strict = false
create = true
dhcp = true
""",
        ("interfaces",),
    )

    add(
        "wireless-embedded-full",
        r"""
[interfaces.vether62]
create = true
up = true

[interfaces.vether62.wireless]
nwid = "SyntaxAudit"
wpakey = "SyntaxPassphrase123"
chan = 6
mode = "11n"
hostap = true

[interfaces.vether65]
create = true
up = false

[interfaces.vether65.wireless]
nwid = "Syntax11a"
wpakey = "SyntaxPassphrase123"
chan = 1
mode = "11a"
hostap = false

[interfaces.vether66]
create = true
up = false

[interfaces.vether66.wireless]
nwid = "Syntax11b"
wpakey = "SyntaxPassphrase123"
chan = 1
mode = "11b"
hostap = false

[interfaces.vether67]
create = true
up = false

[interfaces.vether67.wireless]
nwid = "Syntax11g"
wpakey = "SyntaxPassphrase123"
chan = 1
mode = "11g"
hostap = false

[interfaces.vether68]
create = true
up = false

[interfaces.vether68.wireless]
nwid = "Syntax11ac"
wpakey = "SyntaxPassphrase123"
chan = 1
mode = "11ac"
hostap = false
""",
        ("wireless",),
    )

    add(
        "wireless-file-alternative",
        r"""
[interfaces.vether63]
create = true
up = false

[interfaces.vether63.wireless]
nwid = "SyntaxFileAP"
wpakey_file = "/var/omnid/secrets/syntax-wlan"
chan = 1
hostap = false
""",
    )

    add(
        "wireless-mode-banana-rejected",
        r"""
[interfaces.vether63]
create = true

[interfaces.vether63.wireless]
nwid = "SyntaxFileAP"
wpakey_file = "/var/omnid/secrets/syntax-wlan"
chan = 1
mode = "banana"
hostap = false
""",
        expect="load_reject",
        reject_contains="want 11a",
    )

    add(
        "wireless-mode-hostap-rejected",
        r"""
[interfaces.vether63]
create = true

[interfaces.vether63.wireless]
nwid = "SyntaxFileAP"
wpakey_file = "/var/omnid/secrets/syntax-wlan"
chan = 1
mode = "hostap"
hostap = true
""",
        expect="load_reject",
        reject_contains="want 11a",
    )

    add(
        "routing-full",
        r"""
[interfaces.lo64]
ips = ["127.0.64.1/32"]
create = true
up = true

[interfaces.vether64]
ips = ["10.64.0.1/24"]
create = true
up = true

[routing.static]
"10.64.1.0/24" = { gateway = "127.0.64.1" }
"10.64.2.5/32" = { gateway = "127.0.64.1" }
"10.64.3.0/24" = { interface = "vether64" }
""",
        ("routing",),
    )

    add(
        "unbound-plain-full",
        r"""
[interfaces.vio0]
dhcp = true

[unbound]
enabled = true
listen = ["vio0"]
access = ["10.10.0.0/24", "192.0.2.1/32"]
forwarders = ["9.9.9.9", "1.1.1.1"]
dnssec = false
tls_upstream = false

[unbound.records]
"printer.edge.lan" = "10.10.0.50"
"nas.edge.lan" = "10.10.0.51"
"host.other.test" = "192.0.2.50"
""",
        ("unbound",),
    )

    add(
        "unbound-dot-dnssec",
        r"""
[unbound]
enabled = false
listen = []
access = []
forwarders = ["9.9.9.9#dns.quad9.net", "1.1.1.1#one.one.one.one"]
dnssec = true
tls_upstream = true
""",
    )

    add(
        "unbound-native-document",
        r"""
[unbound]
enabled = false
mode = "native"
config = '''
# Native clauses outside the typed schema.
server:
    interface: 127.0.0.1
    do-ip6: yes
    access-control: 127.0.0.0/8 allow
    hide-identity: yes
    hide-version: yes
    local-zone: "edge.lan." static
    local-data: "printer.edge.lan. 86400 IN AAAA 2001:db8::50"
stub-zone:
    name: "internal.example."
    stub-addr: 192.0.2.53
    stub-first: yes
remote-control:
    control-enable: no
'''
""",
        ("unbound_native",),
    )

    add(
        "unbound-native-typed-conflict",
        r"""
[unbound]
enabled = false
mode = "native"
listen = []
config = "server:"
""",
        expect="load_reject",
        reject_contains="mutually exclusive",
    )

    add(
        "unbound-native-include-reject",
        r"""
[unbound]
enabled = false
mode = "native"
config = "include: /etc/unbound.conf"
""",
        expect="load_reject",
        reject_contains="include is not supported",
    )

    add(
        "unbound-native-managed-includes",
        r"""
[unbound]
enabled = false
mode = "native"
config = '''
server:
    interface: 127.0.0.1
    do-ip6: yes
    access-control: 127.0.0.0/8 allow
include: {{resource:stub-zones}}
include: "{{resource:forward-zones}}"
'''

[unbound.resources]
stub-zones = '''
stub-zone:
    name: "internal.example."
    stub-addr: 192.0.2.53
    stub-first: yes
'''
forward-zones = '''
forward-zone:
    name: "example."
    forward-addr: 192.0.2.54
    forward-first: yes
'''
""",
        ("unbound_resources",),
    )

    add(
        "unbound-native-unknown-resource",
        r"""
[unbound]
enabled = false
mode = "native"
config = "include: {{resource:missing}}"
""",
        expect="load_reject",
        reject_contains="unknown managed resource",
    )

    add(
        "unbound-native-nested-resource",
        r"""
[unbound]
enabled = false
mode = "native"
config = "include: {{resource:outer}}"

[unbound.resources]
outer = "include: {{resource:inner}}"
inner = "server:"
""",
        expect="load_reject",
        reject_contains="nested include is not supported",
    )

    add(
        "unbound-native-external-files",
        r"""
[unbound]
enabled = false
mode = "native"
config = '''
server:
    interface: 127.0.0.1
auth-zone:
    name: "edge.lan."
    zonefile: "{{file:edge-zone}}"
'''

[unbound.files]
edge-zone = '''
$TTL 60
@ IN SOA ns.edge.lan. hostmaster.edge.lan. 1 3600 600 86400 60
printer IN A 10.10.0.50
'''
""",
        ("unbound_files",),
    )

    add(
        "unbound-native-unknown-file",
        r"""
[unbound]
enabled = false
mode = "native"
config = '''
auth-zone:
    name: "edge.lan."
    zonefile: "{{file:missing}}"
'''
""",
        expect="load_reject",
        reject_contains="unknown external file",
    )

    add(
        "unbound-native-malformed-file-reference",
        r"""
[unbound]
enabled = false
mode = "native"
config = "server:\n    username: \"{{file:unterminated\""
""",
        expect="load_reject",
        reject_contains="malformed {{file:name}}",
    )

    add(
        "unbound-native-file-name-traversal-reject",
        r"""
[unbound]
enabled = false
mode = "native"
config = "server:"

[unbound.files]
"../escape" = "not a zone"
""",
        expect="load_reject",
        reject_contains="bad file name",
    )

    add(
        "unbound-native-files-require-native-mode",
        r"""
[unbound]
enabled = false

[unbound.files]
edge-zone = "$TTL 60"
""",
        expect="load_reject",
        reject_contains="requires native mode",
    )

    add(
        "dhcpd-full",
        r"""
[dhcpd]
enabled = true
listen = ["lo0"]
domain = "edge.lan"
dns = ["10.61.0.1", "10.61.0.2"]
default_lease_time = 86400
max_lease_time = 172800

[dhcpd.subnets."10.61.0.0/24"]
router = "10.61.0.1"
dns = ["10.61.0.1", "10.61.0.2"]
range = ["10.61.0.100", "10.61.0.200"]

[dhcpd.subnets."10.62.0.0/25"]
router = "10.62.0.1"
shared_network = "syntax-lan"

[dhcpd.subnets."10.62.0.128/25"]
router = "10.62.0.129"
shared_network = "syntax-lan"

[dhcpd.hosts."printer"]
mac = "AA:BB:CC:DD:EE:01"
address = "10.61.0.50"

[dhcpd.hosts."first-shared"]
mac = "AA:BB:CC:DD:EE:02"
address = "10.62.0.50"

[dhcpd.hosts."second-shared"]
mac = "AA:BB:CC:DD:EE:03"
address = "10.62.0.150"
""",
        ("dhcpd",),
    )

    for value in ("10", "4294967295"):
        add(
            "dhcpd-lease-boundary-" + value,
            f"""
[dhcpd]
enabled = false
default_lease_time = {value}
max_lease_time = {value}
""",
        )
    for value in ("4294967296", "9223372036854775807"):
        add(
            "dhcpd-lease-reject-" + value,
            f"""
[dhcpd]
enabled = false
default_lease_time = {value}
max_lease_time = {value}
""",
            expect="load_reject",
            reject_contains="<= 4294967295",
        )
    for field in ("default_lease_time", "max_lease_time"):
        add(
            f"dhcpd-{field}-independent-lower-reject",
            f"""
[dhcpd]
enabled = false
{field} = 9
""",
            expect="load_reject",
            reject_contains=">= 10",
        )
        add(
            f"dhcpd-{field}-independent-upper-reject",
            f"""
[dhcpd]
enabled = false
{field} = 4294967296
""",
            expect="load_reject",
            reject_contains="<= 4294967295",
        )
        add(
            f"dhcpd-{field}-independent-valid",
            f"""
[dhcpd]
enabled = false
{field} = 10
""",
        )

    add(
        "iked-full",
        r"""
[iked]
enabled = false
globals = [
  "set passive",
  "set decouple",
  "set fragmentation",
  "set dpd_check_interval 30",
]

[[iked.policies]]
name = "syntax audit full policy"
proto = "esp"
from = "10.99.0.0/24"
to = "10.88.0.0/24"
local = "192.0.2.1"
peer = "203.0.113.10"
srcid = "gw1.example.com"
dstid = "gw2.example.com"
psk_file = "/var/omnid/secrets/syntax-iked-psk"
extra = [
  "ikesa enc aes-256-gcm",
  "childsa enc aes-256-gcm",
  "lifetime 60m bytes 1G",
  "config address 10.99.0.1",
  "iface enc0",
  "tag \"ipsec-$domain\"",
  "tap enc0",
]

[[iked.policies]]
name = "syntax audit ah policy"
proto = "ah"
from = "any"
to = "any"
peer = "203.0.113.11"
psk_file = "/var/omnid/secrets/syntax-iked-psk"
extra = ["ikesa enc aes-256-gcm", "childsa auth hmac-sha2-256"]
""",
        ("iked",),
    )

    add(
        "iked-max-psk",
        r"""
[iked]
enabled = false

[[iked.policies]]
name = "syntax audit maximum psk"
from = "10.99.0.0/24"
to = "10.88.0.0/24"
peer = "203.0.113.10"
psk_file = "/var/omnid/secrets/syntax-iked-psk-max"
""",
    )

    add(
        "iked-policy-name-backslash-rejected",
        r"""
[iked]
enabled = false

[[iked.policies]]
name = "syntax audit\\"
from = "10.99.0.0/24"
to = "10.88.0.0/24"
peer = "203.0.113.10"
psk_file = "/var/omnid/secrets/syntax-iked-psk"
""",
        expect="load_reject",
        reject_contains="bad name",
    )

    add(
        "bgpd-full",
        r"""
[bgpd]
enabled = false
router_id = "192.0.2.1"
local_as = 65010
fib_update = false
networks = ["192.0.2.0/24", "198.51.100.0/24"]

[[bgpd.neighbors]]
remote = "203.0.113.10"
remote_as = 65010
description = "syntax audit IPv4 neighbor"
md5_key_file = "/var/omnid/secrets/syntax-bgp-key"
multihop = 255
local_address = "192.0.2.1"
route_reflector = true
cluster_id = "192.0.2.99"
extra = [
  "max-prefix 1000 restart 5",
  "announce IPv4 unicast",
  "announce add-path send all",
  "holdtime 90",
]

[[bgpd.neighbors]]
remote = "2001:db8::10"
remote_as = 65010
md5_password_file = "/var/omnid/secrets/syntax-bgp-password"
multihop = 2
local_address = "2001:db8::1"
route_reflector = false
extra = ["announce IPv6 unicast"]

[bgpd.policy]
defines = [
  "as-set syntax_as { 65010, 65020 }",
  "prefix-set syntax_prefix { 203.0.113.0/24, 198.51.100.0/24 }",
  "origin-set syntax_origin { 203.0.113.0/24 source-as 65010 }",
  "roa-set { 203.0.113.0/24 maxlen 24 source-as 65010 }",
  "aspa-set { customer-as 65010 provider-as { 65020 } }",
  "rtr 203.0.113.20 { descr \"syntax audit\" port 323 min-version 2 }",
]
rules = [
  "allow from 203.0.113.10 prefix-set syntax_prefix",
  "deny from any AS 65020",
  "match from any origin-set syntax_origin set localpref 100",
  "match from any ovs valid",
  "match from 203.0.113.10 set community 65000:100",
]
""",
        ("bgpd",),
    )

    add(
        "bgpd-as-boundary",
        r"""
[bgpd]
enabled = false
router_id = "192.0.2.1"
local_as = 4294967295
fib_update = true
networks = []

[[bgpd.neighbors]]
remote = "198.51.100.7"
remote_as = 4294967295
route_reflector = true
""",
    )

    add(
        "bgpd-native-document",
        r"""
[bgpd]
enabled = false
mode = "native"
config = '''
# include md5sig ipsec socket dump are commented examples, not directives.
AS 65010
router-id 192.0.2.1
fib-update no
neighbor 203.0.113.10 {
    descr "include md5sig ipsec socket dump are descriptive text"
    remote-as 65020
}
network 192.0.2.0/24
allow from 203.0.113.10
allow to any prefix 192.0.2.0/24
'''
""",
        ("bgpd_native",),
    )

    add(
        "bgpd-native-managed-resource",
        r"""
[bgpd]
enabled = false
mode = "native"
config = '''
AS 65010
router-id 192.0.2.1
fib-update no
include "{{resource:neighbors}}"
network 192.0.2.0/24
allow from 203.0.113.10
allow to any prefix 192.0.2.0/24
'''

[bgpd.resources]
neighbors = '''
neighbor 203.0.113.10 {
    descr "managed native resource"
    remote-as 65020
}
'''
        """,
        ("bgpd_resources",),
    )

    add(
        "bgpd-native-unknown-resource-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = 'include "{{resource:missing}}"'
        """,
        expect="load_reject",
        reject_contains="unknown managed resource",
    )

    add(
        "bgpd-native-nested-resource-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = 'include "{{resource:outer}}"'

[bgpd.resources]
outer = 'include "{{resource:inner}}"'
inner = "AS 65020"
        """,
        expect="load_reject",
        reject_contains="nested include is not supported",
    )

    add(
        "bgpd-native-bad-resource-name-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = "AS 65010"

[bgpd.resources]
"bad name" = "AS 65020"
        """,
        expect="load_reject",
        reject_contains="bad resource name",
    )

    add(
        "bgpd-typed-resources-load-reject",
        r"""
[bgpd]
enabled = false

[bgpd.resources]
peer = "AS 65020"
        """,
        expect="load_reject",
        reject_contains="requires native mode",
    )

    add(
        "bgpd-native-typed-conflict",
        r"""
[bgpd]
enabled = false
mode = "native"
fib_update = true
config = "AS 65010"
""",
        expect="load_reject",
        reject_contains="mutually exclusive",
    )

    add(
        "bgpd-native-missing-config",
        r"""
[bgpd]
enabled = false
mode = "native"
""",
        expect="load_reject",
        reject_contains="requires config",
    )

    add(
        "bgpd-native-config-requires-mode",
        r"""
[bgpd]
enabled = false
router_id = "192.0.2.1"
local_as = 65010
config = "AS 65010"
""",
        expect="load_reject",
        reject_contains="requires native mode",
    )

    for token in ("include", "md5sig", "ipsec", "socket", "dump"):
        add(
            f"bgpd-native-{token}-load-reject",
            f"""
[bgpd]
enabled = false
mode = "native"
config = "{token}"
""",
            expect="load_reject",
            reject_contains=token,
        )

    add(
        "bgpd-native-escaped-include-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = 'in\clude "/etc/bgpd.extra"'
""",
        expect="load_reject",
        reject_contains="include",
    )

    add(
        "bgpd-native-sentinel-include-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = "in\u0001clude /etc/bgpd.extra"
""",
        expect="load_reject",
        reject_contains="bgpd native config: expansion sentinel bytes are not supported",
    )

    add(
        "bgpd-native-sentinel-md5sig-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = "tcp md5\u0002sig key deadbeef"
""",
        expect="load_reject",
        reject_contains="bgpd native config: expansion sentinel bytes are not supported",
    )

    add(
        "bgpd-native-macro-include-load-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = '''
x = "include"
$x "/etc/bgpd.extra"
'''
""",
        expect="load_reject",
        reject_contains="macro references are deferred",
    )

    add(
        "bgpd-multihop-1-rejected",
        r"""
[bgpd]
enabled = false
router_id = "192.0.2.1"
local_as = 65010
fib_update = true

[[bgpd.neighbors]]
remote = "203.0.113.10"
remote_as = 65010
multihop = 1
""",
        expect="load_reject",
        reject_contains="multihop must be 2-255",
    )

    add(
        "wireguard-full",
        r"""
[interfaces.wg61]
ips = ["10.61.9.1/24"]
create = true
up = true

[wireguard.wg61]
private_key = "@@PRIV1@@"
listen_port = 65535
strict = true

[[wireguard.wg61.peers]]
public_key = "@@PEER1@@"
allowed_ips = ["10.61.1.0/24", "10.61.2.7/32"]
endpoint = "203.0.113.10:65535"
preshared_key = "@@PSK1@@"
persistent_keepalive = 3600
description = "native syntax audit peer"

[[wireguard.wg61.peers]]
public_key = "@@PEER2@@"
allowed_ips = ["10.61.3.0/24"]
endpoint = "one.one.one.one:51820"

[interfaces.wg62]
ips = ["10.62.9.1/24"]
create = true
up = false

[wireguard.wg62]
private_key_file = "/var/omnid/secrets/syntax-wg-private"
listen_port = 1
strict = false

[[wireguard.wg62.peers]]
public_key = "@@PEER3@@"
allowed_ips = ["10.62.1.0/24"]
preshared_key_file = "/var/omnid/secrets/syntax-wg-psk"
persistent_keepalive = 1
""".replace("@@PRIV1@@", secret["priv1"])
        .replace("@@PEER1@@", secret["peer1"])
        .replace("@@PEER2@@", secret["peer2"])
        .replace("@@PEER3@@", secret["peer3"])
        .replace("@@PSK1@@", secret["psk1"]),
        ("wireguard",),
    )

    add(
        "sysctl-full",
        r"""
[sysctl]
"net.inet.ip.forwarding" = "1"
"kern.somaxconn" = "512"
"kern.hostname" = "r1"
""",
        ("sysctl",),
    )

    add(
        "negative-unbound-native-reject",
        r"""
[unbound]
enabled = false
mode = "native"
config = '''
server:
    definitely-invalid-omnid-directive: yes
'''
""",
        expect="native_reject",
    )

    add(
        "negative-pf-native-reject",
        r"""
[firewall]
rules = ["this is definitely not valid pf syntax"]
""",
        expect="native_reject",
    )

    add(
        "negative-bgpd-native-reject",
        r"""
[bgpd]
enabled = false
router_id = "192.0.2.1"
local_as = 65010
fib_update = true

[bgpd.policy]
rules = ["allow from"]
""",
        expect="native_reject",
    )

    add(
        "negative-bgpd-native-document-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = '''
AS 65010
this is definitely not valid native bgpd syntax
'''
""",
        expect="native_reject",
    )

    add(
        "negative-bgpd-native-resource-reject",
        r"""
[bgpd]
enabled = false
mode = "native"
config = '''
AS 65010
include "{{resource:bad}}"
'''

[bgpd.resources]
bad = "this is definitely not valid native bgpd syntax"
""",
        expect="native_reject",
    )

    add(
        "negative-iked-native-reject",
        r"""
[iked]
enabled = false
globals = ["set definitely_invalid"]
""",
        expect="native_reject",
    )


def main():
    if os.geteuid() != 0:
        raise RuntimeError("run as root on the OpenBSD target")
    if not Path(OMNID).is_file() or not COMMITTED.is_file():
        raise RuntimeError("omnid is not installed on this target")

    key_values = {
        "priv1": random_key(),
        "peer1": random_key(),
        "peer2": random_key(),
        "peer3": random_key(),
        "psk1": random_key(),
    }
    build_cases(key_values)

    required = source_fields()
    missing = sorted(required - COVERED)
    extra = sorted(COVERED - required)
    if missing or extra:
        print("FAIL coverage inventory")
        print("missing:", *missing, sep="\n  ")
        print("unexpected:", *extra, sep="\n  ")
        return 1
    print(f"coverage: {len(required)}/{len(required)} typed semantic fields")

    baseline = run([OMNID, "status"])
    if baseline.returncode != 0:
        print("FAIL baseline omnid status:", baseline.stderr.strip())
        return 1
    if (
        "candidate differs: false" not in baseline.stdout
        or "live == committed: true" not in baseline.stdout
    ):
        print("FAIL baseline is not clean; refusing to replace the candidate")
        print(baseline.stdout)
        return 1
    baseline_hash = hashlib.sha256(COMMITTED.read_bytes()).hexdigest()

    work = Path(tempfile.mkdtemp(prefix="omnid-native-syntax-", dir="/var/omnid/tmp"))
    work.chmod(0o700)
    snapshot = work / "committed.conf"
    shutil.copyfile(COMMITTED, snapshot)
    snapshot.chmod(0o600)

    secret_values = {
        "syntax-wlan": "SyntaxFilePassphrase123",
        "syntax-bgp-key": "deadbeefcafe0102",
        "syntax-bgp-password": "SyntaxBgpPassword",
        "syntax-iked-psk": "deadbeefcafe1234",
        "syntax-iked-psk-max": "ab" * 1024,
        "syntax-wg-private": random_key(),
        "syntax-wg-psk": random_key(),
    }
    installed = []
    results = []
    try:
        for name, value in secret_values.items():
            if (SECRETS / name).exists():
                raise RuntimeError(f"refusing to replace pre-existing secret {name}")
            result = run([OMNID, "secret", "set", name], value)
            if result.returncode != 0:
                raise RuntimeError(f"could not seed {name}: {result.stderr.strip()}")
            installed.append(name)

        for case in CASES:
            candidate = work / (case["name"] + ".toml")
            candidate.write_text(case["toml"])
            candidate.chmod(0o600)
            loaded = run([OMNID, "load", str(candidate)])
            if case["expect"] == "load_reject":
                detail = (loaded.stdout + loaded.stderr).strip()
                needle = case["reject_contains"]
                ok = loaded.returncode != 0 and (not needle or needle in detail)
                detail = (
                    "expected a model/load rejection"
                    + (f" containing {needle!r}" if needle else "")
                    + ": "
                    + detail
                )
                if loaded.returncode == 0:
                    checked = run([OMNID, "check"])
                    detail += (
                        "\nUNEXPECTED LOAD SUCCESS; NATIVE CHECK: "
                        + (checked.stdout + checked.stderr).strip()
                    )
                else:
                    checked = None
            elif case["expect"] == "native_reject":
                if loaded.returncode != 0:
                    ok = False
                    detail = (
                        "negative control rejected during load, not native validation"
                    )
                    checked = None
                else:
                    checked = run([OMNID, "check"])
                    ok = checked.returncode != 0 and "validate" in (
                        checked.stdout + checked.stderr
                    )
                    detail = (checked.stdout + checked.stderr).strip()
            else:
                if loaded.returncode != 0:
                    ok = False
                    detail = "LOAD: " + (loaded.stdout + loaded.stderr).strip()
                    checked = None
                else:
                    checked = run([OMNID, "check"])
                    ok = checked.returncode == 0
                    detail = (checked.stdout + checked.stderr).strip()
            results.append((case["name"], ok, detail))
            print(("PASS " if ok else "FAIL ") + case["name"])
            if not ok:
                print(detail)

        failures = [name for name, ok, _ in results if not ok]
        print(
            f"native syntax: {len(results) - len(failures)}/{len(results)} cases passed"
        )
        return 1 if failures else 0
    finally:
        restored = run([OMNID, "load", str(snapshot)])
        for name in reversed(installed):
            run([OMNID, "secret", "rm", name])
        status = run([OMNID, "status"])
        final_hash = hashlib.sha256(COMMITTED.read_bytes()).hexdigest()
        clean = (
            restored.returncode == 0
            and status.returncode == 0
            and final_hash == baseline_hash
            and "candidate differs: false" in status.stdout
            and "live == committed: true" in status.stdout
        )
        print("cleanup:", "clean" if clean else "FAILED")
        shutil.rmtree(work, ignore_errors=True)
        if not clean:
            print(status.stdout + status.stderr)
            raise RuntimeError(
                "candidate/secret cleanup did not restore a clean baseline"
            )


if __name__ == "__main__":
    sys.exit(main())
