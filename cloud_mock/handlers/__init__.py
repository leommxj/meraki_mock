"""Device data-source handlers (pollers) for the mock cloud.

Every module that pulls state from an AP over the overlay tunnel lives in
this package. The device-side paths consumed are declared ONCE here:

- CLICK: Click handlers, read via `/click_read?handler=<path>` on the AP's
  evhttpd (overlay port 7749). `{n}` formats to the radio index (mon{n}).
- PROC:  files read via `/read_file?file=<path>`. `{n}` = radio index.
- SYS:   files read via `/read_file?file=<path>`. `{ifname}` = interface.

All paths verified live on MR56 (axe-29/30); see
docs/mr56_device_notes.md "Cloud-facing service surface".
"""

RADIOS = (0, 1)                 # mon0 = 2.4 GHz, mon1 = 5 GHz (mon2 = scan)
RADIO_BAND = {0: "2.4 GHz", 1: "5 GHz"}

CLICK = {
    # --- per-radio status (format with n=<radio index>) ---
    "cur_channel": "mon{n}_decap/channels_available/current_channel",
    "cur_width": "mon{n}_decap/channels_available/current_width",
    "dfs_nol": "mon{n}_decap/channels_available/dfs_nol_list",
    "txstats": "mon{n}_decap/txstats/stats_xml",
    # --- association table / wireless health ---
    "assoc_xml": "association_table/cur_assoc_list_xml",
    "time_to_arp": "association_table/time_to_arp",
    "time_to_dhcp": "association_table/time_to_dhcp",
    "time_to_dns": "association_table/time_to_dns",
    "cur_alerts": "association_table/current_alerts",
    "clients_alerting": "association_table/clients_alerting",
    # --- BLE beacon tracking ---
    "ble_ibeacon": "ble_probe_tracker/list_ibeacon_xml",
    "ble_eddystone": "ble_probe_tracker/list_eddystone_xml",
    # --- uplink PoE / switch negotiation ---
    "lldp_poe": "lldp_snoop_wired0/pse_allocated_power",
    "lldp_upoe": "lldp_snoop_wired0/is_upoe_capable",
    "lldp_bt": "lldp_snoop_wired0/is_bt_capable",
    "cdp_poe": "cdp_snoop_wired0/pse_allocated_power",
}

PROC = {
    "util_cur": "/proc/net/madwifi/mon{n}/current_channel_utilization",
    "util_table": "/proc/net/madwifi/mon{n}/channel_utilization",
    "chan_caps": "/proc/net/madwifi/mon{n}/all_channel_info",
    "sta_assoc": "/proc/net/madwifi/mon{n}/sta_assoc",
}

SYS = {
    "link_speed": "/sys/class/net/{ifname}/speed",
    "link_duplex": "/sys/class/net/{ifname}/duplex",
}

UPLINK_IFACE = "wired0"
