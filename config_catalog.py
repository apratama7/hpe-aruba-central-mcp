"""Catalog of New Central configuration profiles (network-config/v1alpha1/<profile_type>).

Maps a feature ("add a VLAN", "configure OSPF", ...) to the profile type that holds it and the
device functions it applies to. The MCP tools use it to answer "which profile do I need for X",
and central_config_discover checks which of these types exist in a live tenant.

source:
  "api"  - the path is listed in HPE's New Central API reference / API release notes.
  "used" - used successfully by this server against a live tenant.
  "guess"- name derived from the UI/API reference title; confirm with central_config_discover
           before relying on it (Central answers 404 for an unknown type).

singleton=True means a single-instance profile: no name in the path, e.g. /lacp or /ip-routing.
Assign it with an empty profile instance.
"""

from __future__ import annotations

SWITCH = ("ACCESS_SWITCH", "AGG_SWITCH", "CORE_SWITCH")
ACCESS = ("ACCESS_SWITCH",)
AGG_CORE = ("AGG_SWITCH", "CORE_SWITCH")
AP = ("CAMPUS_AP", "MICROBRANCH_AP")
GW = ("BRANCH_GW", "MOBILITY_GW", "VPNC")
NAC = ("SERVICE_PERSONA",)
ALL_DEV = SWITCH + AP + GW


def _p(key, title, profile_type, category, applies, source="api", singleton=False, notes=""):
    return {"key": key, "title": title, "profile_type": profile_type, "category": category,
            "applies_to": list(applies), "source": source, "singleton": singleton, "notes": notes}


CATALOG: list[dict] = [
    # --- System -----------------------------------------------------------------------
    _p("ntp", "NTP servers", "ntp", "system", ALL_DEV,
       notes="A default profile (Aruba-ntp, pool.ntp.org) usually exists; read it to learn the schema."),
    _p("dns", "DNS servers / domain", "dns", "system", ALL_DEV, source="guess"),
    _p("system-info", "Hostname, contact, location, timezone", "system-info", "system", ALL_DEV, singleton=True),
    _p("local-management", "Local management (admin access, local users)", "local-management", "system", ALL_DEV),
    _p("management-users", "Management user accounts", "management-users", "system", ALL_DEV, source="guess",
       notes="Admin users. If 404, look for the user settings inside 'local-management'."),
    _p("management-user-groups", "Management user groups", "management-user-groups", "system", ALL_DEV,
       source="guess"),
    _p("snmp", "SNMP", "snmp", "system", ALL_DEV, source="guess"),
    _p("logging", "Syslog / logging", "logging", "system", ALL_DEV, source="guess"),
    _p("ip-source-interfaces", "Source interface for management protocols", "ip-source-interfaces", "system",
       SWITCH + GW),
    _p("switch-profiles", "Switch profile (platform-wide settings)", "switch-profiles", "system", SWITCH),
    _p("switch-chassis", "Switch chassis settings", "switch-chassis", "system", SWITCH),
    _p("device-profile", "Device profile", "device-profile", "system", SWITCH),
    _p("config-checkpoint", "Configuration checkpoints", "config-checkpoint", "system", ALL_DEV),
    _p("job-scheduler", "Job scheduler", "job-scheduler", "system", SWITCH),
    _p("sysmon", "System monitoring thresholds", "sysmon", "system", SWITCH),
    _p("rmon-alarms", "RMON alarms", "rmon-alarms", "system", SWITCH),

    # --- Interfaces -------------------------------------------------------------------
    _p("port-profile", "Switch port profile (access/trunk VLANs, PoE, STP edge, auth)", "sw-port-profiles",
       "interfaces", SWITCH, notes="Assign VLANs and port behaviour to switch ports through this profile."),
    _p("interface-profiles", "Interface profiles", "interface-profiles", "interfaces", SWITCH),
    _p("ethernet-interfaces", "Physical interfaces (per port, e.g. 1/1/1)", "ethernet-interfaces", "interfaces",
       SWITCH + GW, notes="Port names contain '/'; they are URL-encoded automatically. Usually a LOCAL profile "
                          "of one device (scope='device:<serial>')."),
    _p("mgmt-interface", "Management interface (OOBM IP, gateway, VRF mgmt)", "mgmt-interfaces", "interfaces",
       SWITCH + GW, notes="Device-specific: create it as a LOCAL profile on the device scope."),
    _p("vlan-interfaces", "VLAN interfaces / SVI (IP address, helper, VRF)", "vlan-interfaces", "interfaces",
       SWITCH + GW, notes="Per-device IPs go into a LOCAL profile on the device scope."),
    _p("loopback-interfaces", "Loopback interfaces", "loopback-interfaces", "interfaces", SWITCH + GW),
    _p("sub-interfaces", "Sub-interfaces", "sub-interfaces", "interfaces", SWITCH + GW),
    _p("lag", "LAG / port-channel (members, LACP mode)", "portchannels", "interfaces", SWITCH + GW),
    _p("lacp", "LACP global settings", "lacp", "interfaces", SWITCH, singleton=True),
    _p("lldp", "LLDP", "lldp", "interfaces", ALL_DEV),
    _p("cdp", "CDP", "cdp", "interfaces", SWITCH),
    _p("ufd", "Uplink failure detection", "ufd", "interfaces", SWITCH),
    _p("static-macs", "Static MAC entries", "static-macs", "interfaces", SWITCH),
    _p("mirrors", "Port mirroring sessions", "mirrors", "interfaces", SWITCH),
    _p("sflow", "sFlow", "sflow", "interfaces", SWITCH),
    _p("ap-uplinks", "AP uplink settings", "ap-uplinks", "interfaces", AP),
    _p("ap-port-profiles", "AP Ethernet port profile", "ap-port-profiles", "interfaces", AP, source="guess"),
    _p("gw-port-profiles", "Gateway port profile", "gw-port-profiles", "interfaces", GW, source="guess"),

    # --- VLANs & L2 -------------------------------------------------------------------
    _p("vlan", "VLAN (layer 2 VLAN id + name)", "layer2-vlan", "vlans-l2", SWITCH + AP + GW, source="used",
       notes="Profile name = VLAN id, e.g. '10'."),
    _p("vlan-range", "VLAN ranges", "layer2-vlan-range", "vlans-l2", SWITCH),
    _p("stp", "Spanning tree (MSTP/RPVST, priority, BPDU guard)", "stp", "vlans-l2", SWITCH,
       notes="Default profile 'Aruba-stp' (MSTP) usually exists."),
    _p("loop-protect", "Loop protect", "loop-protect", "vlans-l2", SWITCH),
    _p("vrrp", "VRRP instances", "vrrp", "vlans-l2", AGG_CORE + GW),
    _p("vrrp-global", "VRRP global settings", "vrrp-global", "vlans-l2", AGG_CORE + GW),
    _p("mvrp", "MVRP", "mvrp", "vlans-l2", SWITCH),
    _p("smartlink", "Smart link", "smartlink", "vlans-l2", SWITCH),

    # --- High availability ------------------------------------------------------------
    _p("vsx", "VSX (ISL, keepalive, role, system-mac)", "vsx-profiles", "high-availability", AGG_CORE,
       notes="Usually a LOCAL profile at the device or site scope."),
    _p("vsf", "VSF stack (members, links, secondary member)", "stacks", "high-availability", ACCESS,
       notes="VSF bring-up is per stack: LOCAL profile on the device/stack scope."),
    _p("vsf-template", "VSF stack template", "vsf-templates", "high-availability", ACCESS, source="guess"),
    _p("tracking-object", "Tracking objects", "tracking-object", "high-availability", SWITCH + GW),

    # --- Routing & overlays -----------------------------------------------------------
    _p("ip-routing", "IP routing global settings", "ip-routing", "routing", SWITCH + GW, singleton=True),
    _p("vrf", "VRF (RD, route targets)", "vrfs", "routing", SWITCH + GW),
    _p("static-route", "Static routes", "static-route", "routing", SWITCH + GW),
    _p("l3-route", "Layer 3 route settings", "l3-route", "routing", SWITCH + GW),
    _p("ospf", "OSPFv2 (instance per VRF, areas, interfaces)", "ospfv2", "routing", SWITCH + GW,
       notes="Name = '<instance-tag><vrf>' key as Central expects; read an existing one first."),
    _p("ospfv3", "OSPFv3", "ospfv3", "routing", SWITCH + GW),
    _p("bgp", "BGP (AS, neighbors, address families)", "bgp", "routing", SWITCH + GW),
    _p("route-map", "Route maps", "route-maps", "routing", SWITCH + GW),
    _p("prefix-list", "Prefix lists", "prefix-lists", "routing", SWITCH + GW),
    _p("community-list", "Community lists", "community-lists", "routing", SWITCH + GW),
    _p("aspath-list", "AS-path lists", "aspath-lists", "routing", SWITCH + GW),
    _p("bfd", "BFD", "bfd", "routing", SWITCH + GW),
    _p("evpn", "EVPN (VNIs, RD/RT)", "evpn", "routing", AGG_CORE + ACCESS),
    _p("vxlan", "VXLAN interface", "interface-vxlan", "routing", AGG_CORE + ACCESS, source="guess"),
    _p("rip", "RIP", "rip", "routing", SWITCH + GW),
    _p("pim", "PIM router", "pim-router", "routing", SWITCH + GW),
    _p("multicast", "Multicast global", "multicast-global", "routing", SWITCH + GW),
    _p("msdp", "MSDP", "msdp", "routing", SWITCH),
    _p("multicast-static-route", "Multicast static routes", "multicast-static-route", "routing", SWITCH),

    # --- Network services -------------------------------------------------------------
    _p("dhcp-pool", "DHCP pool", "dhcp-pool", "network-services", SWITCH + GW),
    _p("dhcp-server", "DHCP server", "dhcp-server", "network-services", SWITCH + GW),
    _p("dhcp-relay", "DHCP relay (ip helper-address)", "dhcp-relay", "network-services", SWITCH + GW),
    _p("dhcp-snooping", "DHCP snooping (global / per VLAN)", "dhcp-snooping", "network-services", SWITCH),
    _p("dhcp-snooping-interface", "DHCP snooping trusted ports", "dhcp-snooping-interface", "network-services",
       SWITCH),
    _p("arp-inspection", "Dynamic ARP inspection", "dynamic-arp-inspection", "network-services", SWITCH),
    _p("ip-source-lockdown", "IP source lockdown", "ip-source-lockdown", "network-services", SWITCH),
    _p("nd-snooping", "ND snooping", "nd-snooping", "network-services", SWITCH),
    _p("udp-forwarder", "UDP broadcast forwarder", "udp-broadcast-forwarders", "network-services", SWITCH),
    _p("ipsla", "IP SLA", "ipsla", "network-services", SWITCH + GW),
    _p("mgmd", "IGMP/MLD (MGMD)", "mgmd-global", "network-services", SWITCH),
    _p("mdns", "Multicast DNS", "multicast-dns", "network-services", SWITCH),
    _p("qos", "QoS global", "qos-global", "network-services", SWITCH, source="guess"),

    # --- Security & AAA ---------------------------------------------------------------
    _p("auth-server", "RADIUS / TACACS server", "auth-servers", "security", ALL_DEV,
       notes="Shared secrets are hidden in tool output."),
    _p("auth-server-group", "Authentication server group", "server-groups", "security", ALL_DEV, source="used"),
    _p("auth-server-global", "Auth server global settings", "auth-server-global-config", "security", ALL_DEV),
    _p("aaa-profile", "AAA profile", "aaa-profile", "security", ALL_DEV),
    _p("dot1x", "802.1X authenticator (ports)", "dot1xauth", "security", SWITCH + GW),
    _p("macauth", "MAC authentication (ports)", "macauth", "security", SWITCH + GW),
    _p("stateful-dot1x", "Stateful 802.1X", "stateful-dot1x-profiles", "security", AP + GW),
    _p("auth-survivability", "Auth survivability", "auth-survivability", "security", AP + GW + SWITCH),
    _p("radius-modifiers", "RADIUS modifiers", "radius-modifiers", "security", ALL_DEV),
    _p("ubt", "User-based tunneling (switch -> gateway)", "ubt", "security", SWITCH,
       notes="Points switches at the gateway cluster; pair with roles that use gateway tunneling."),
    _p("port-security", "Port security", "port-security", "security", SWITCH),
    _p("mac-lockout", "MAC lockout", "mac-lockout", "security", SWITCH),
    _p("macsec", "MACsec", "macsec", "security", SWITCH),
    _p("mka", "MKA", "mka", "security", SWITCH),
    _p("keychain", "Keychains", "keychains", "security", SWITCH + GW),
    _p("copp", "Control plane policing", "copp", "security", SWITCH),
    _p("certificates", "Certificates", "certificates", "security", ALL_DEV),
    _p("certificate-store", "Certificate store", "certificate-store", "security", ALL_DEV),
    _p("net-groups", "Network groups", "net-groups", "security", SWITCH + GW),

    # --- Roles & policy ---------------------------------------------------------------
    _p("role", "User roles (VLAN, policies, gateway tunneling)", "roles", "roles-policy", ALL_DEV, source="used"),
    _p("policy", "Security policy (role-based firewall rules)", "policies", "roles-policy", ALL_DEV, source="used",
       notes="Add the policy to 'policy-groups' before assigning it."),
    _p("policy-group", "Policy group (global evaluation order)", "policy-groups", "roles-policy", ALL_DEV,
       source="used", singleton=True, notes="One global list; handled entry by entry."),
    _p("role-acl", "Role ACLs (switch)", "role-acls", "roles-policy", SWITCH),
    _p("role-gpid", "Role GPID", "role-gpids", "roles-policy", ALL_DEV, source="used"),
    _p("alias", "Named object alias (hosts/networks)", "aliases", "roles-policy", ALL_DEV, source="used"),
    _p("net-service", "Network services (ports/protocols)", "net-services", "roles-policy", ALL_DEV, source="used"),
    _p("object-group", "Object groups", "object-groups", "roles-policy", SWITCH + GW, source="guess"),

    # --- Wireless (AP) ----------------------------------------------------------------
    _p("wlan", "WLAN / SSID", "wlan-ssids", "wireless", AP, source="used"),
    _p("radio", "Radio profile (channels, power, width)", "radios", "wireless", AP),
    _p("ap-system", "AP system settings", "ap-system", "wireless", AP, source="guess"),
    _p("ids", "Wireless IDS", "ids", "wireless", AP),
    _p("alg", "Wireless ALG", "alg", "wireless", AP),
    _p("passpoint", "Passpoint / Hotspot 2.0", "passpoint", "wireless", AP),
    _p("mesh", "Mesh", "mesh", "wireless", AP, source="guess"),

    # --- Gateway ----------------------------------------------------------------------
    _p("gw-system", "Gateway system settings", "gw-system", "gateway", GW, source="guess"),
    _p("tunnel", "Tunnel interfaces", "tunnel", "gateway", GW + SWITCH),
    _p("tunnel-group", "Tunnel groups", "tunnel-groups", "gateway", GW),
    _p("firewall", "Gateway firewall settings", "firewall", "gateway", GW, source="guess"),
    _p("gw-cluster", "Gateway cluster", "gw-clusters", "gateway", GW, source="guess"),

    # --- Telemetry --------------------------------------------------------------------
    _p("device-fingerprinting", "Device fingerprinting", "devicefingerprinting", "telemetry", SWITCH + GW),
    _p("flow-tracking", "Flow tracking", "flow-tracking", "telemetry", SWITCH + GW),
    _p("client-insight", "Client insight", "client-insight", "telemetry", SWITCH, singleton=True),
]

CATEGORIES = sorted({c["category"] for c in CATALOG})

# Feature words a user or an LLD may use -> catalog key.
ALIASES = {
    "vlan": "vlan", "vlans": "vlan", "l2 vlan": "vlan",
    "svi": "vlan-interfaces", "interface vlan": "vlan-interfaces", "vlan interface": "vlan-interfaces",
    "port profile": "port-profile", "access port": "port-profile", "trunk": "port-profile",
    "lag": "lag", "lacp": "lag", "port-channel": "lag", "portchannel": "lag", "link aggregation": "lag",
    "ntp": "ntp", "time": "ntp", "dns": "dns", "hostname": "system-info", "timezone": "system-info",
    "routing": "ip-routing", "static route": "static-route", "static routing": "static-route",
    "stp": "stp", "spanning tree": "stp", "mstp": "stp", "rpvst": "stp",
    "vrrp": "vrrp", "bgp": "bgp", "ospf": "ospf", "route map": "route-map", "route-map": "route-map",
    "prefix list": "prefix-list", "vrf": "vrf", "evpn": "evpn", "vxlan": "vxlan",
    "radius": "auth-server", "tacacs": "auth-server", "authentication server": "auth-server",
    "server group": "auth-server-group", "aaa": "aaa-profile", "802.1x": "dot1x", "dot1x": "dot1x",
    "mac auth": "macauth", "ubt": "ubt", "user based tunneling": "ubt",
    "vsf": "vsf", "stack": "vsf", "stacking": "vsf", "vsx": "vsx",
    "dhcp pool": "dhcp-pool", "dhcp server": "dhcp-server", "dhcp relay": "dhcp-relay", "ip helper": "dhcp-relay",
    "dhcp snooping": "dhcp-snooping", "management interface": "mgmt-interface", "oobm": "mgmt-interface",
    "admin user": "management-users", "user admin": "management-users", "local user": "management-users",
    "role": "role", "roles": "role", "policy": "policy", "security policy": "policy", "acl": "role-acl",
    "ssid": "wlan", "wlan": "wlan", "radio": "radio", "snmp": "snmp", "syslog": "logging",
}

# Order in which an LLD is usually pushed: objects referenced by others come first.
APPLY_ORDER = ["system", "security", "roles-policy", "vlans-l2", "routing", "interfaces", "high-availability",
               "network-services", "wireless", "gateway", "telemetry"]


def find(term: str) -> list[dict]:
    """Catalog entries matching a feature word, a catalog key or a profile type."""
    t = (term or "").strip().lower()
    if not t:
        return []
    key = ALIASES.get(t)
    hits = [c for c in CATALOG if c["key"] == (key or t) or c["profile_type"] == t]
    if hits:
        return hits
    return [c for c in CATALOG if t in c["title"].lower() or t in c["key"] or t in c["profile_type"]]


def by_type(profile_type: str) -> dict | None:
    return next((c for c in CATALOG if c["profile_type"] == profile_type), None)
