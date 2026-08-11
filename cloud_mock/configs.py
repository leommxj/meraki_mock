#!/usr/bin/env python3
"""Thread-safe config store with per-device overrides.

The default config lives in `served_config` (path configurable). A device
with an override file at `<configs_dir>/<mac>/config` is served that
file instead; devices without an override inherit the default file.

The config file is self-describing: every layer the UI edits is readable
straight from the file via marker comments, so no sidecar storage exists:

    # BEGIN-base-BEGIN        managed keys (DEFAULTS + form), overrides
    ...                       already applied; these are the served values
    # END-base-END
    # BEGIN-override-BEGIN    user overrides as COMMENTS (inert on the AP;
    # vap0:fbt_adaptive true  "key value" replaces a managed key, a bare
    # some_key               "key" drops it from the base block)
    # END-override-END
    # BEGIN-append-BEGIN      everything below is served verbatim
    ...
    (optional inject-cert payload block at EOF)

A file WITHOUT any markers (hand-written or pre-refactor) is read as a
legacy file: every active `key value` line goes to the base layer (first
occurrence wins, duplicates dropped), only comments/blank/free text
becomes the append layer. It is normalized into the marked layout on the
next save — no migration step needed. The file is served to APs exactly
as written.

The inject-cert payload/sinkhole handling is code-managed: the payload
is a marked block appended while enabled, and the nextunnel sinkhole
posture is part of the base block.
"""

import base64
import os
import re
import threading

from devices import norm_mac

# Markers wrapping the injected cert payload in the served
# config file, so it can be cleanly replaced/removed on later saves.
PAYLOAD_BEGIN = "# BEGIN mock payload"
PAYLOAD_END = "# END mock payload"

# Layer section markers. The whole layer model round-trips through these
# comments; the AP ignores them, the UI parses them back out.
BASE_BEGIN = "# BEGIN-base-BEGIN"
BASE_END = "# END-base-END"
OVR_BEGIN = "# BEGIN-override-BEGIN"
OVR_END = "# END-override-END"
APPEND_BEGIN = "# BEGIN-append-BEGIN"

_MARKERS = {BASE_BEGIN, BASE_END, OVR_BEGIN, OVR_END, APPEND_BEGIN}

# nextunnel sinkhole keys forming part of the "real cloud fully blocked"
# default posture. They are code-managed because the device keeps the
# FIRST occurrence of a config key: while the inject-cert payload
# (which supplies its own nextunnel_* keys) is enabled, these blocking
# lines must be removed from the file or the payload values would never
# take effect. When the payload is disabled again, they are restored.
NEXTUNNEL_BLOCK_LINES = (
    "nextunnel_enabled false",
    "nextunnel_server_addresses 127.0.0.1:443",
    "nextunnel_server_names localhost",
)
# nextunnel keys that must not appear unmanaged in the file while the
# payload is active (they are supplied by the payload itself).
NEXTUNNEL_PAYLOAD_KEYS = (
    "nextunnel_enabled",
    "nextunnel_server_addresses",
    "nextunnel_server_names",
    "nextunnel_backend_name",
    "nextunnel_backend_ipv6",
)
# Payload-only keys: dropped whenever the payload is disabled.
NEXTUNNEL_PAYLOAD_ONLY_KEYS = (
    "nextunnel_backend_name",
    "nextunnel_backend_ipv6",
)


def _key_of(line):
    """Config key of a `key value` line, else None."""
    s = line.strip()
    if s and not s.startswith("#") and " " in s:
        return s.split(" ", 1)[0]
    return None


DEFAULT_EVENT_LOG_SYSLOG_EVENTS = (
    "association 16 6 disassociation 16 6 aps_association_reject 16 6 11r_association 16 6 "
    "11r_fast_roam 16 6 wpa_auth 16 6 wpa_deauth 16 6 wpa_client_deauth 16 6 8021x_auth 16 6 "
    "8021x_guest_auth 16 6 8021x_critical_auth 16 6 8021x_deauth 16 6 8021x_client_deauth 16 "
    "6 8021x_eap_success 16 6 8021x_canned_eap_success 16 6 8021x_eap_failure 16 6 "
    "8021x_radius_timeout 16 6 8021x_client_timeout 16 6 cli_set_rad_parms 16 6 "
    "cli_set_rad_okc_parms 16 6 cli_set_rad_pmksa_parms 16 6 8021x_server_err_msg 16 6 "
    "multi_auth_vlan_restriction 16 6 radius_server_attribute_mismatch 16 6 "
    "8021x_invalid_group_policy 16 6 dhcp_lease 16 6 dhcp_release 16 6 dhcp_nak 16 6 "
    "dhcp_problem 16 6 multiple_dhcp_servers_detected 16 6 dhcp_no_leases 16 6 rogue_dhcp 16 "
    "6 dhcp_blocked 16 6 mandatory_dhcp_drop 16 6 splash_auth 16 6 ad_auth 16 6 ad_connect 16 "
    "6 ad_failure 16 6 open_auth_success 16 6 l3roaming_start_set_anchor 16 6 "
    "l3roaming_set_anchor_done 16 6 l3roaming_set_anchor_success 16 6 "
    "l3roaming_set_anchor_fail 16 6 l3roaming_assign_anchor 16 6 l3roaming_lost_anchor 16 6 "
    "l3roaming_assign_hosting 16 6 GW_CL_INVALID_EVT 16 6 GW_CL_ANCHORED_EVT 16 6 "
    "GW_CL_HANDOFF_EVT 16 6 GW_CL_IDLE_STATE_EVT 16 6 GW_CL_DELETE_EVT 16 6 "
    "GW_CL_IP_CONFLICT_EVT 16 6 GW_CL_RADIUS_IP_EVT 16 6 noise_avoid_begin 16 6 "
    "noise_avoid_end 16 6 channel_scan 16 6 spectrum_scan_start 16 6 auto_rf_channel_change "
    "16 6 auto_tx_power_change 16 6 auto_rx_sop_change 16 6 sunray_auto_tx_power_change 16 6 "
    "sunray_auto_rf_channel_change 16 6 sunray_auto_rf_fra_change 16 6 "
    "ai_rrm_lite_auto_tx_power_change 16 6 ai_rrm_lite_auto_rf_channel_change 16 6 "
    "ai_rrm_lite_auto_rf_fra_change 16 6 afc_response 16 6 boot 16 6 "
    "boosterpack_mismatch_event 16 6 boosterpack_not_detected_event 16 6 dfs_event 16 6 "
    "cf_block 16 6 sf_url_block 16 6 sf_binary_block 16 6 carrier_event 16 6 radius_mac_auth "
    "16 6 radius_mab_timeout 16 6 radius_mac_auth_failover 16 6 "
    "radius_dynamic_vlan_assignment 16 6 radius_invalid_vlan_name 16 6 "
    "radius_invalid_group_policy 16 6 vpn_connectivity_change 16 6 vpn_hub_change 16 6 "
    "vpn_registry_change 16 6 vpn_sl2 16 6 device_packet_flood 16 6 packet_flood 16 6 "
    "bcast_deauth 16 6 mac_spoofing_attack 16 6 bcast_deauth_attack 16 6 "
    "bcast_disassoc_attack 16 6 bcast_disassoc 16 6 rogue_ap_association 16 6 "
    "device_containment 16 6 ACCESSLOGP 16 6 ACCOUNTING_PORT_CHANGED 16 6 ACTIVE 16 6 "
    "ADDRESS_ASSIGN 16 6 ALLDEADSERVER 16 6 ALL_SOURCE_PORT_EXHAUSTED 16 6 "
    "ALL_SOURCE_PORT_EXHAUSTED_AFTER_CLEANUP 16 6 AP_DISJOIN 16 6 AP_JOIN 16 6 AP_JOIN_FAIL "
    "16 6 AP_TUNNEL_CLEANUP_PENDING 16 6 AP_TUNNEL_EXIST 16 6 AP_UPGRADE_MOUNT_FAILURE 16 6 "
    "AUTHFAIL 16 6 AUTHFAILIPV6 16 6 AUTHENTICATION_FAILED 16 6 AUTHENTICATION_PORT_CHANGED "
    "16 6 AUTHORITATIVE_CLOCK 16 6 AUTOCERTFAIL 16 6 AUTOCERTFAILWARN 16 6 AUTOCERTERR 16 6 "
    "AUTOENROLL_KEY_LOCKED 16 6 AUTHERR 16 6 AUTOSAVE 16 6 AUTH_PASSED 16 6 AUTH_UPDATE 16 6 "
    "BADATTRLIST 16 6 BADCFG 16 6 BADOID 16 6 BAD_ADDR 16 6 BAD_GLIBC_BUF_FREE 16 6 "
    "BAD_PACK_LEN 16 6 BIND_LINE_STATUS 16 6 BOOTTIME 16 6 "
    "BOOTTIME_GET_ISSU_INFO_OF_REMOTE_CHASSIS_FAILED 16 6 BROAD_ACE_WARN_ANY 16 6 "
    "BUFF_LEN_EXCD 16 6 BUFFER_OVERFLOW 16 6 CANNOT_BUNDLE2 16 6 CANNOT_OPEN_SOCKET 16 6 "
    "CA_SERVER_CERT_EXPIRED 16 6 CA_SERVER_LABEL_TOO_LONG 16 6 CA_SERVER_TP_NOT_PRESENT 16 6 "
    "CDSA_CERT_WITH_SHA1 16 6 CERTIFICATE_INVALID 16 6 CERTIFICATE_INVALID_EXPIRED 16 6 "
    "CERTIFICATE_INVALID_NOT_YET_VALID 16 6 CERTIFICATE_INVALID_SUBJECT 16 6 "
    "CERTIFICATE_INVALID_UNAUTHORIZED 16 6 CERTIFICATE_REVOKED 16 6 CERTIFSSEND 16 6 "
    "CERTIFSRECV 16 6 CERTPENDING 16 6 CERTPENDERR 16 6 CERTREJECT 16 6 CERTRENEWMANUAL 16 6 "
    "CERTRETFAIL 16 6 CERT_ENROLL_AUTO 16 6 CERT_ENROLL_CANCEL 16 6 CERT_ENROLL_FAIL 16 6 "
    "CERT_ENROLL_MANUAL 16 6 CERT_ENROLL_RETRY 16 6 CERT_ENROLL_RETRY_FAIL 16 6 "
    "CERT_EXPIRY_ALERT 16 6 CERT_EXPIRY_WARNING 16 6 CERT_INSTALL 16 6 CERT_REENROLL 16 6 "
    "CERT_RENEW_AUTO 16 6 CERT_RENEW_FAIL 16 6 CERT_ROLLOVER 16 6 CERT_ROLLOVER_ACTIVE 16 6 "
    "CERT_SHADOW_ACTIVE 16 6 CERT_SHADOW_INSTALL 16 6 CERT_SHADOW_INSTALL_FAIL 16 6 CHANGED "
    "16 6 CHASSIS_MONITOR_BOOT_TIME_PRINT 16 6 CHASSIS_REMOVED 16 6 CLI_DEPRECATED 16 6 "
    "CLI_ENGINE_WRITE_FAIL 16 6 CLI_ROLLBACK_WARN 16 6 CLOUDM_ONBOARDING_HTTPCON_ERROR 16 6 "
    "CLOCKUPDATE 16 6 COLDSTART 16 6 COMM_FAILED 16 6 COMPATIBLE 16 6 CONFD_SUB_FAIL 16 6 "
    "CONFIG_C 16 6 CONFIG_COMMIT_FAIL 16 6 CONFIG_I 16 6 CONFIG_MONITOR_NOTIF 16 6 "
    "CONFIG_NEWER 16 6 CONFIG_P 16 6 CONFIG_REJECT_W 16 6 CONFIG_UPDATER_ERR 16 6 "
    "CONFIG_UPDATER_NOTIF 16 6 CONFIGAUTOSAVE 16 6 CONTINUE_PRODUCER 16 6 CORRUPTCONTEXT 16 6 "
    "COUNTERS 16 6 COUNTRY_CFG_DEPRECATED_CLI 16 6 CPUHOG 16 6 "
    "CRFT_CLEARCOUNTERS_REQUEST_SUCCESS 16 6 CRFT_COLLECT_REQUEST_FAIL 16 6 "
    "CRFT_COLLECT_REQUEST_SUCCESS 16 6 CRLHTTPFETCHFAIL 16 6 CRLHTTPFETCHREDIR 16 6 "
    "CRL_FETCH_FAIL 16 6 CRL_HTTP_FAIL 16 6 CRL_INSERT_FAIL 16 6 CRL_LDAP_QUERY 16 6 "
    "CSDL_COMPLIANCE_FAIL 16 6 CSDL_COMPLIANCE_KEY_SIZE_FAIL 16 6 "
    "CSDL_COMPLIANCE_KEY_SIZE_WARNING 16 6 CSDL_COMPLIANCE_RSA_WEAK_KEYS 16 6 "
    "CSDL_COMPLIANCE_WARNING 16 6 CSR_FINGERPRINT 16 6 CSR_FINGERPRINT_UNSIGNED 16 6 "
    "CS_CERT_EXPIRED 16 6 CS_CERT_GEN_FAIL 16 6 CS_CERT_INVALID 16 6 CS_CERT_NOT_PRESENT 16 6 "
    "CS_CRIT_STORAGE 16 6 CS_DELETE 16 6 CS_DELETE_TP_KEY 16 6 CS_DISABLED 16 6 CS_ENABLED 16 "
    "6 CS_GRANT_AUTO 16 6 CS_GRANT_AUTO_CACERT 16 6 CS_GRANT_AUTO_CACERT_FAILURE 16 6 "
    "CS_GRANT_AUTO_RA 16 6 CS_GRANT_AUTO_RACERT 16 6 CS_ISSUER_NAME_INVALID 16 6 "
    "CS_PUBLISH_STORAGE 16 6 CS_REJECT_AUTO 16 6 CS_ROLLOVER_ACTIVE 16 6 "
    "CS_ROLLOVER_AVAILABLE 16 6 CS_ROLLOVER_FAIL 16 6 CS_ROLLOVER_TRIGGER 16 6 "
    "CS_SUBJECT_NAME_FAIL 16 6 CURL_FETCH_ERR 16 6 DATAERROR 16 6 DATAINCONSISTENCY 16 6 "
    "DEBUG 16 6 DECLINE_CONFLICT 16 6 DEVICE_HAS_BEEN_REGISTERED 16 6 DEVICE_RELOAD_MESSAGE "
    "16 6 DISABLE 16 6 DISABLE_ASYNC 16 6 DMI_NOTIFY_NETCONF_START 16 6 "
    "DMI_WARN_NETCONF_START 16 6 DMI_NOTIFY_RESTCONF_START 16 6 DMI_WARN_RESTCONF_START 16 6 "
    "DROP_GLOBAL_POLICER 16 6 DROP_PUNT_CAUSE 16 6 DTLS_NEGOTIATED_CIPHER 16 6 "
    "DTLS_SESSION_CLOSED 16 6 DTLS_SESSION_ESTABLISHED 16 6 DUPADDR 16 6 DUPLICATE 16 6 "
    "DUPLICATE_INFO 16 6 DYNSYNCFAIL 16 6 ELEMENT_CRITICAL 16 6 ELEMENT_WARNING 16 6 ENABLE "
    "16 6 ENABLED 16 6 ENROLL_PKCS12 16 6 ENTRY_CREATED 16 6 ERROR_NOTIFY 16 6 EWLC_GEN_ERR "
    "16 6 EXCESS_ARP_ACTIVITY 16 6 EXCESS_NDP_ACTIVITY 16 6 EXCESS_SERVICE 16 6 FAULT 16 6 "
    "FIELD_NOT_FOUND 16 6 FINGERPRINT_EXEC 16 6 FIPS_AUDIT_FCS_DTLSC_DTLS_NEGOTIATED_CIPHER "
    "16 6 FIPS_AUDIT_FCS_RADSEC_SERVER_CERTIFICATE_VALIDATION_FAILURE 16 6 "
    "FIPS_AUDIT_FCS_RADSEC_SERVER_IDENTITY_CHECK_FAILURE 16 6 "
    "FIPS_AUDIT_FCS_TLSC_EXT_2_TLS_SESSION_ESTABLISHED_FAILURE 16 6 "
    "FIPS_AUDIT_FCS_TLSC_TLS_SESSION_ESTABLISHED 16 6 FIPS_AUDIT_FCS_TLSC_TLS_SESSION_CLOSED "
    "16 6 FORKFAIL 16 6 FORMATLONG 16 6 GDOI_ON_OFF 16 6 GETCARACERT 16 6 GETPOOLS 16 6 "
    "GETROUTES 16 6 GET_CERT_INITIAL 16 6 GW_REACHABLE 16 6 GW_UNREACHABLE 16 6 HIDDEN 16 6 "
    "HIGHCPU 16 6 HISTSUMM 16 6 HOSTNAME_RESOLVE_ERR 16 6 HTTPREDIRECT 16 6 IDENTFAIL 16 6 "
    "IDENTSAVE 16 6 IFS_DEVICE_OIR 16 6 INPUT_QFULL_ERR 16 6 INSCARD 16 6 IN_COMPLIANCE 16 6 "
    "INSTALL_AUTO_ABORT 16 6 INSTALL_AUTO_ABORT_TIMER_PROGRESS 16 6 INSTALL_COMPLETED_INFO 16 "
    "6 INSTALL_START_INFO 16 6 INSSPA 16 6 INVALIDCACERT 16 6 INVALIDFORMAT 16 6 "
    "INVALID_GPM_ACCESS 16 6 INVALID_GPM_ACCESS_DATA 16 6 INVALID_GPM_ACCESS_INFO 16 6 "
    "INVALID_ID 16 6 INVALID_INPUT 16 6 INVALID_PACKET 16 6 IOS_INTR_OVER_LIMIT 16 6 "
    "IOS_INTR_OVER_LIMIT_HIGH_STIME 16 6 IPACCESSLOGS 16 6 IPV4_FIB_SEND_FAILED 16 6 "
    "IPV4_REASSEMBLY_TIMEOUT 16 6 IPV6_REASSEMBLY_TIMEOUT 16 6 ISAKMP_ON_OFF 16 6 "
    "ISSUER_NAME_NOT_BER 16 6 ISSU_COMP_CHECK_FAILED 16 6 KEY_ADDITION 16 6 KEY_CMP_MISMATCH "
    "16 6 KEY_DELETED 16 6 KA_MISSED 16 6 L3DONTBNDL2 16 6 LINK_DOWN 16 6 LINK_UP 16 6 "
    "LOGGER_DROPPED 16 6 LOGGINGHOST_STARTSTOP 16 6 LOGIN_FAILED 16 6 "
    "LOGIN_OR_ENABLE_MLIST_CHANGE 16 6 LOGIN_PASSED 16 6 LOGIN_SUCCESS 16 6 LOG_CLEARED 16 6 "
    "LOG_CONFIG_CHANGE 16 6 LOGOUT 16 6 LOAD_EXCEED 16 6 LOAD_RECOVER 16 6 LOCKDOWN 16 6 "
    "LOCKDOWN_INITIATED 16 6 LONG_EXEC_BATCH 16 6 LOOPBACK 16 6 LOG_RATELIMIT 16 6 LOWSPACE "
    "16 6 LOWSPACERECOVER 16 6 MAC_CONFLICT 16 6 MAC_LEARN_VIOL_SYS_LIMIT 16 6 "
    "MAINTENANCE_MODE_OFF 16 6 MAINTENANCE_MODE_ON 16 6 MALLOC_FAILED 16 6 MEM_ALLOC_FAIL 16 "
    "6 MERAKI_LED_MGMT_ERR 16 6 MERAKI_RESET_ERR 16 6 MERAKI_RESET_RECOVERY 16 6 "
    "MERAKI_TUN_IF_INFO 16 6 MUTUALLY_EXCLUSIVE_CONFIG 16 6 METHOD_LIST_STATE 16 6 MISMATCH "
    "16 6 MODEL_RPC_I 16 6 MODULERESET 16 6 MSGDISPATCH 16 6 NACM_INIT 16 6 NAK 16 6 "
    "NETCONF_SSH_CRITICAL 16 6 NETCONF_SSH_INFO 16 6 NOACCOUNTINGRESPONSE 16 6 NOATTRLIST 16 "
    "6 NOATTRLISTDEF 16 6 NODE_LOCATION_CHANGED 16 6 NOENGINEID 16 6 NOENGINEIDV6 16 6 "
    "NOAUTOSAVE 16 6 NOCONFIGAUTOSAVE 16 6 NOFLASH 16 6 NOHOSTNAME 16 6 "
    "NON_AUTHORITATIVE_CLOCK 16 6 NON_AUTHORITATIVE_CLOCK_CA 16 6 NON_TLS_SERVER_CONFIGURED "
    "16 6 NOPUBLICSERV 16 6 NOSERV 16 6 NOSERVERS 16 6 NOSHADOWAUTOSAVE 16 6 NOSERVNAME 16 6 "
    "NOSPACE 16 6 NOT_ALLOWED_ONLINE 16 6 NOT_SUPPORTED 16 6 NOTQ 16 6 NO_LEASE 16 6 NO_MATCH "
    "16 6 NV_BLOCK_INIT 16 6 OBJ_DWNLD_TO_DP_FAILED 16 6 OBJ_DWNLD_TO_DP_RESUME 16 6 "
    "OCSP_CONTENT_MISMATCH 16 6 OCSP_FETCH_FAIL 16 6 OCSP_RESPONSE_FAIL 16 6 "
    "OCSP_RESPONSE_STATUS 16 6 OCSP_SERVER_CERT_VALIDATE 16 6 OCSP_SERVER_NO_RESP 16 6 "
    "OCSP_SERVER_RESP_COMP 16 6 OCSP_SERVER_RESP_DECODE 16 6 OCSP_SERVER_RESP_DECODE_FAIL 16 "
    "6 OCSP_SERVER_RESP_SIGN 16 6 OCSP_SERVER_RESP_VARIFY 16 6 OCSP_SUCCESS 16 6 "
    "OBJ_DWNLD_TO_DP_STUCK 16 6 OFFLINECARD 16 6 ONLINECARD 16 6 OPERATION_ERROR_MESSAGE 16 6 "
    "OVERRUN 16 6 PAE_STARTUP 16 6 PAE_STARTUP_DELAY 16 6 PEMFAIL 16 6 PEMOK 16 6 "
    "PING_CONFLICT 16 6 PKCS12_IMPORT_FAILURE 16 6 PKI_CRL_DOWNLOADED 16 6 PKI_EVENT_LOG 16 6 "
    "PLATFORM 16 6 PLATFORM_ERROR 16 6 PNP_BEST_UDI_UPDATE 16 6 PNP_CDP_UPDATE 16 6 "
    "PNP_DISCOVERY_STOPPED 16 6 PNP_DNS_SERVER_SET 16 6 PNP_DOMAIN_NAME_SET 16 6 "
    "PNP_SUDI_UPDATE 16 6 PORTNOTINAGGPORT 16 6 PRI_TUNNEL_STATE 16 6 PRIVCFG_ENCRYPT_SUCCESS "
    "16 6 PRIVCFG_ENCRYPT_SUCC 16 6 PROCFAIL 16 6 PROCHOLDDOWN 16 6 PROCPATH_CLIENT_HOG 16 6 "
    "PROC_EMPTY_EXEC_FILE 16 6 QUERY_KEY 16 6 RADIUS_ALIVE 16 6 RADIUS_DEAD 16 6 "
    "RADIUS_PARSE_FAIL 16 6 RADIUS_SERVER_KEY_UPDATE 16 6 RADIUS_TIMER_FAILED_TO_START 16 6 "
    "RADIUS_TIMER_FAILED_TO_STOP 16 6 RADSEC_SERVER_CERTIFICATE_VALIDATION_FAILURE 16 6 "
    "RADSEC_SERVER_IDENTITY_CHECK_FAILURE 16 6 RBM_ERR 16 6 RELEASE 16 6 RELOAD 16 6 "
    "REMPEM_FM 16 6 REMSPA 16 6 RESET 16 6 REPLAY_ERROR_DTLS 16 6 RESETDEADSERVER 16 6 "
    "RESTART 16 6 RIPC_LINK_DOWN 16 6 RIPC_LINK_UP 16 6 RIPC_LINK_UP_FAIL 16 6 "
    "RMI_GW_DECISION_DEFERRED 16 6 RMI_LINK_DOWN 16 6 ROUTER_CERT_EXPIRED 16 6 RMI_LINK_UP 16 "
    "6 RP_LINK_DOWN 16 6 RP_LINK_UP 16 6 SEC_TUNNEL_STATE 16 6 SECRETDEFINEFAILED 16 6 "
    "SELF_TEST_END 16 6 SELF_TEST_START 16 6 SERVERALIVE 16 6 SERVERTYPEMISMATCH 16 6 "
    "SERVER_ADDRESS_CHANGED 16 6 SERVER_AUTH_METH_ERR 16 6 SERVER_INTERNAL_ERROR 16 6 "
    "SERVER_KEY_NOT_PRESENT 16 6 SERVER_TP_CREATE_FAIL 16 6 SERVICE_INTERNAL 16 6 SERVREF 16 "
    "6 SERVNORADIUS 16 6 SERVREFNAME 16 6 SERVUNDEF 16 6 SET_SOCKET_OPTION_FAIL 16 6 "
    "SET_SOCK_VRF_INTERFACE_FAIL 16 6 SET_SOURCE_INTERFACE_FAIL 16 6 SET_VRF_FAIL 16 6 "
    "SESS_LOGOUT 16 6 SESS_TIMEOUT 16 6 SHADOW_REC_PURGE_COMPLETE 16 6 SHADOW_REC_PURGE_START "
    "16 6 SHADOWAUTOSAVE 16 6 SLA_TRUSTPOINT_CHANGE 16 6 SNMPCOMMUNITY 16 6 SNMPSTOP 16 6 "
    "SNMP_GROUP_SEC_LEVEL 16 6 SNMP_USER_SEC_LEVEL 16 6 SOCKET_BIND_FAIL_SOURCE_INTERFACE 16 "
    "6 SOCKET_CONNECT_FAIL 16 6 SOCKET_OPEN 16 6 SOCKET_OPERATION_FAILURE 16 6 SOCKETSEND 16 "
    "6 SOURCEPORTALLOCERROR 16 6 SSH2_CLOSE 16 6 SSH2_SESSION 16 6 SSH2_UNEXPECTED_MSG 16 6 "
    "SSH2_USERAUTH 16 6 SSH_CLOSE 16 6 SSH_COMPLIANCE_VIOLATION_HOSTK_ALGO 16 6 "
    "STACK_LINK_CHANGE 16 6 STATE_CHANGED 16 6 STATICROUTESACROSSTOPO 16 6 STATUS 16 6 "
    "SUBJECT_NAME_NOT_BER 16 6 SUDI_INFO 16 6 SUDI_INSTALL_FAILURE 16 6 SW_COMPATIBLE 16 6 "
    "SW_INCOMPATIBLE 16 6 SYNCFAIL 16 6 SYNC_COMPLETE 16 6 SYNC_ERR 16 6 SYNC_NEEDED 16 6 "
    "SYNC_START 16 6 SYSTEM_SHELL_LOG 16 6 SYSTEM_SECURITY_MODE_CHANGE 16 6 "
    "SYS_TLS_DEPRECATION 16 6 TIMEHOG 16 6 TLV_LIST_GLOBALLY 16 6 TLSC_TLS_SESSION_CLOSED 16 "
    "6 TLSC_TLS_SESSION_ESTABLISHED 16 6 TLSC_TLS_SESSION_ESTABLISHED_FAILURE 16 6 "
    "TLS_DEPRECATION 16 6 TLS_SESSION_CLOSED 16 6 TLS_SESSION_ESTABLISHED 16 6 "
    "TRUSTPOINT_CA_CERTIFICATE_INSTALL_FAILURE 16 6 TRUSTPOINT_CREATE 16 6 TRUSTPOINT_DELETE "
    "16 6 TRUSTPOINT_ROUTER_CERTIFICATE_INSTALL_FAILURE 16 6 TRUSTPOOL_AUTO_UPDATE 16 6 "
    "TRUSTPOOL_AUTO_UPDATE_DISABLED 16 6 TRUSTPOOL_CERTIFICATE_SAVE_CHANGE 16 6 "
    "TRUSTPOOL_DOWNLOAD_FAIL 16 6 TRUSTPOOL_DOWNLOAD_FAILURE 16 6 TRUSTPOOL_DOWNLOAD_SUCCESS "
    "16 6 TRANSTO 16 6 TRUSTPOOL_EXPIRATION_WARNING 16 6 TTY_EXPIRE_TIMER 16 6 "
    "UAC_FOUND_IPV4_UPLINK 16 6 UAC_GW_ARP_PROBE_SCORE_CHANGE 16 6 UAC_SWITCH_IPV4_UPLINK 16 "
    "6 UAC_UPLINK_DNS_LOOKUP_FAILED 16 6 UPDOWN 16 6 UPDOWN1 16 6 UPDOWN2 16 6 UNKNOWNAPI 16 "
    "6 UNSUPPORTED_DATA 16 6 UNUSABLE_KEY_USAGE 16 6 USERNAME_CONFIGURATION 16 6 "
    "USER_PASSWORD_UPDATE 16 6 USER_PRIVILEGE_UPDATE 16 6 VIEWNAMELENGTH 16 6 VIOLATION 16 6 "
    "VIRT_SERV_CLI 16 6 VTP_DOMAIN_NAME_CHG 16 6 WARMSTART 16 6 WEBLOGIN_SUCCESS 16 6 "
    "ZEROATTRLEN 16 6 state_change 16 6 channel_changed 16 6 config_change 16 6 ssh_login 16 "
    "6 radio_reset 16 6 failsafe_mode 16 6"
)


# Hotspot-capable radios, as (radio index, title, width choices, mode
# choices). Radio parameters (channel/width/power/mode) are per-RADIO:
# every VAP on a radio shares them. The MR56's wifi2 is a dedicated scan
# radio (no VAPs), so it is intentionally not listed; for other AP
# models, extend this list.
RADIOS = (
    (0, "Radio 0 (2.4 GHz)", ("20", "40"),
     (("3", "802.11g"), ("4", "802.11n"), ("6", "802.11ax (HE)"))),
    (1, "Radio 1 (5 GHz)", ("20", "40", "80", "160"),
     (("4", "802.11n"), ("5", "802.11ac"), ("6", "802.11ax (HE)"))),
)


def _build_radio_fields(radios):
    """Per-radio form fields, generated from RADIOS (key patterns)."""
    out = []
    for i, _t, widths, modes in radios:
        out += [
            (f"default_channel_mon{i}", "wireless", "channel", "text",
             None, f"radio{i}"),
            (f"channel_width_mon{i}", "wireless", "width", "choice",
             widths, f"radio{i}"),
            (f"tx_power_limit_wifi{i}", "wireless", "power (dBm)", "text",
             None, f"radio{i}"),
            (f"max_mode_wifi{i}", "wireless", "mode", "choice", modes,
             f"radio{i}"),
        ]
    return tuple(out)


RADIO_FIELDS = _build_radio_fields(RADIOS)


# Keys the mock must never serve. They are owned by the config.local policy
# layer (access lock / lifecycle) or are dangerous on the device: a /24
# clients_mask triggers MerakiConfig::reset() wiping the entire config.
BLOCKED_KEY_PREFIXES = ("clients_",)
BLOCKED_KEYS = frozenset((
    "claimed", "rma_mode_enabled",
    "serial_access_enabled", "serial_access_check",
    "serial_access_code_hash", "serial_allow_odm",
    "more_keys", "root_access_list",
    "firewall_host_ssh", "firewall_inet_ssh",
    "leave_config_local_alone",
    "eng_only_safe_config_fallback_enabled",
))


def check_blocked_keys(text):
    """Raise ValueError if any active config line uses a blocked key."""
    for lineno, line in enumerate(str(text).splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        key = s.split(None, 1)[0]
        if key in BLOCKED_KEYS or key.startswith(BLOCKED_KEY_PREFIXES):
            raise ValueError(
                f"line {lineno}: key {key!r} is blocked "
                "(owned by config.local or dangerous on device)")


class ConfigStore:
    RADIOS = RADIOS
    RADIO_FIELDS = RADIO_FIELDS
    # Form-managed fields, in UI order, grouped for the Config tab.
    # (config key, group, label, kind, choices, sub)
    #   kind "text":   free input; empty value removes the key
    #   kind "bool":   (unset)/true/false select; (unset) removes the key
    #   kind "choice": select with fixed choices; (unset) removes the key
    #   sub: sub-group inside the group ("radio<N>", see RADIO_FIELDS)
    # Native fields map 1:1 to AP keys; mock fields are persisted as comments.
    FIELDS = (
        ("event_log_syslog_servers", "sysbase",
         "Event syslog servers (ip port)", "text", None, None),
        ("airmarshal_events_syslog_servers", "sysbase",
         "AirMarshal syslog servers (ip port)", "text", None, None),
        ("ntp_enabled", "sysbase", "NTP", "bool", None, None),
        ("country", "wireless", "Country", "text", None, None),
        ("five_ghz_radio_enabled", "wireless", "five_ghz_radio_enabled",
         "bool", None, None),
        ("wips_enabled", "misc", "WIPS detection", "bool", None, None),
        ("wips_contain_enabled", "misc",
         "WIPS containment (deauths neighbors; keep false)", "bool", None,
         None),
        ("nextunnel_enabled", "sysbase", "Use mock cloud nextunnel",
         "bool", None, None),
        ("anti_reboot", "sysbase",
         "Suppress watchdog reboots (/tmp/reboot_dangerous)", "bool", None,
         None),
        ("inject_cert_enabled", "sysbase", "Inject CA on boot",
         "bool", None, None),
        ("inject_cert_addr", "sysbase", "gRPC advertise addr",
         "text", None, None),
        ("inject_cert_name", "sysbase", "Backend name",
         "text", None, None),
        ("inject_cert_ipv6", "sysbase", "Backend IPv6",
         "text", None, None),
        ("inject_cert_cert", "sysbase", "CA certificate (PEM)",
         "text", None, None),
    )
    FORM_KEYS = tuple(f[0] for f in FIELDS) + \
        tuple(f[0] for f in RADIO_FIELDS)
    GROUPS = ("sysbase", "wireless", "misc")

    # Per-VAP form fields. VAP sections are dynamic: the form manages
    # vap<N>:<suffix> for every suffix here, for any N (N is editable in
    # the UI — different models have different VAP layouts). The UI shows
    # the enabled_wifi* keys as one "radios" dropdown and expands it back
    # to the per-radio keys on submit; the store stays 1:1.
    VAP_FIELDS = (
        ("local_ssid", "SSID", "text"),
        ("wpa_psk_passphrase", "Passphrase", "text"),
        ("enabled", "Enabled", "bool"),
    ) + tuple((f"enabled_wifi{i}", f"on {title}", "bool")
              for i, title, _w, _m in RADIOS)
    # Keys ensured for every VAP present in a saved config (setdefault).
    VAP_DEFAULTS = {
        "enabled": "true",
        "wpa_psk_enabled": "true",
        "wpa2_psk_only": "true",
        "no_nat_enabled": "true",
        "lan_isolation_enabled": "false",
        "hidden_ssid": "false",
        "vlan_tagging_enabled": "false",
        **{f"enabled_wifi{i}": "true" for i, _t, _w, _m in RADIOS},
    }
    DEFAULTS = {
        "valid_config": "true",
        "five_ghz_radio_enabled": "true",
        "country": "US",
        "nextunnel_enabled": "true",
    }

    # Keys that are mock-tool extensions or controlled by the mock.
    MOCK_KEYS = frozenset(
        ("nextunnel_enabled", "anti_reboot") +
        tuple(k for k, *_ in FIELDS if k.startswith("inject_cert_"))
    )

    VAP_INDICES_KEY = "__vap_indices"
    _VAP_RE = re.compile(r"^vap(\d+):(.+)$")
    _VAP_FIELD_NAMES = frozenset(f[0] for f in VAP_FIELDS)

    @classmethod
    def _vaps_of(cls, keys):
        """Sorted VAP indices present in a collection of config keys."""
        out = set()
        for k in keys:
            m = cls._VAP_RE.match(k)
            if m:
                out.add(int(m.group(1)))
        return sorted(out)

    @classmethod
    def _is_form_key(cls, key):
        """A key the form may set: a static field or a vap<N>:<suffix>."""
        if key in cls.FORM_KEYS:
            return True
        m = cls._VAP_RE.match(key)
        return bool(m) and m.group(2) in cls._VAP_FIELD_NAMES

    def __init__(self, path, configs_dir=None, extra_commands=None):
        self._path = path
        self._configs_dir = configs_dir
        self._extra_commands = extra_commands or []
        self._lock = threading.RLock()

    # -- scoping ----------------------------------------------------------

    def _device_path(self, mac):
        mac = norm_mac(mac)
        if mac == "unknown":
            raise ValueError("no config scope for unknown device")
        return os.path.join(self._configs_dir, mac, "config")

    def has_override(self, mac):
        if not self._configs_dir:
            return False
        try:
            return os.path.isfile(self._device_path(mac))
        except ValueError:
            return False

    def create_override(self, mac):
        """Materialize a per-device override starting from Default config."""
        with self._lock:
            path = self._device_path(mac)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if not os.path.isfile(path):
                with open(self._path, "rb") as fh:
                    data = fh.read()
                with open(path, "wb") as fh:
                    fh.write(data)
                os.chmod(path, 0o600)
            return path

    def delete_override(self, mac):
        with self._lock:
            path = self._device_path(mac)
            try:
                os.remove(path)
            except FileNotFoundError:
                pass

    def _path_for(self, mac=None):
        """Effective file for reads: override if it exists, else Default."""
        if mac and self._configs_dir:
            try:
                p = self._device_path(mac)
                if os.path.isfile(p):
                    return p
            except ValueError:
                pass
        return self._path

    # -- parsing ----------------------------------------------------------

    @staticmethod
    def _parse(lines):
        """Parse config lines -> (base, overrides, append, payload_present, mock_params).

        base:      ordered dict of the base block's active keys.
        overrides: list of override lines (uncommented, as the user sees
                   them in the UI).
        append:    list of verbatim lines after the append marker.
        mock_params: dict of # @mock key value lines in the override block.

        Files without markers are legacy: managed keys (DEFAULTS/KEYS)
        form the base (first occurrence wins), the rest is append.
        Lines inside the payload block are skipped entirely (the payload
        is code-managed, not a user layer).
        """
        base = {}
        overrides = []
        append = []
        mock_params = {}
        payload_present = False
        in_payload = False
        section = None  # None | "base" | "ovr" | "append"
        saw_markers = False
        for line in lines:
            s = line.strip()
            if s == PAYLOAD_BEGIN:
                in_payload = True
                payload_present = True
                continue
            if s == PAYLOAD_END:
                in_payload = False
                continue
            if in_payload:
                continue
            # Legacy unmarked payloads (containerman injection) are also
            # treated as payload lines, not as editable config keys.
            if s.startswith("containerman "):
                payload_present = True
                continue
            if s == BASE_BEGIN:
                section, saw_markers = "base", True
                continue
            if s == BASE_END:
                section = None
                continue
            if s == OVR_BEGIN:
                section, saw_markers = "ovr", True
                continue
            if s == OVR_END:
                section = None
                continue
            if s == APPEND_BEGIN:
                section, saw_markers = "append", True
                continue
            if section == "base":
                k = _key_of(line)
                if k and k not in base:
                    base[k] = s.split(" ", 1)[1]
            elif section == "ovr":
                t = line
                if t.startswith("#"):
                    inner = t[1:]
                    if inner.lstrip().startswith("@mock "):
                        parts = inner.lstrip()[6:].strip().split(None, 1)
                        if len(parts) == 2:
                            mock_params[parts[0]] = parts[1]
                        continue
                    if inner.startswith(" "):
                        inner = inner[1:]
                    overrides.append(inner.rstrip())
                else:
                    overrides.append(t.rstrip())
            else:
                # append section, or stray content outside any marker
                append.append(line.rstrip("\n"))
        if not saw_markers:
            # legacy file: every active key/value line goes to the base
            # layer; only comments/blank/free text stays in append
            legacy_base, legacy_append = {}, []
            for line in append:
                k = _key_of(line)
                if k:
                    if k not in legacy_base:
                        legacy_base[k] = line.strip().split(" ", 1)[1]
                    # duplicate lines dropped (device keeps first)
                else:
                    legacy_append.append(line)
            base, append = legacy_base, legacy_append
        return base, overrides, append, payload_present, mock_params

    def _read_file(self, path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except FileNotFoundError:
            lines = []
        return self._parse(lines)

    def load(self, mac=None):
        """Effective layers for the given scope: {cfg, overrides, append}."""
        with self._lock:
            base, overrides, append, _payload_present, mock_params = \
                self._read_file(self._path_for(mac))
            cfg = dict(base)
            cfg.update(mock_params)
            return {"cfg": cfg,
                    "overrides": "\n".join(overrides),
                    "append": "\n".join(append)}

    # -- rendering --------------------------------------------------------

    @staticmethod
    def _apply_overrides(managed, overrides_lines):
        """Apply override lines to a managed dict (in place).

        "key value" replaces/adds the key; a bare "key" removes it.
        """
        for line in overrides_lines:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if len(parts) == 1:
                managed.pop(parts[0], None)
            else:
                managed[parts[0]] = parts[1]

    def _render(self, managed, overrides_lines, append_lines):
        """Compute the config text from layers and return text + warnings."""
        managed = dict(managed)
        append_lines = list(append_lines)
        warning_messages = []

        mock_params = {}
        for k in list(managed):
            if k in self.MOCK_KEYS:
                mock_params[k] = managed.pop(k)

        nt_enabled = mock_params.get("nextunnel_enabled") == "true"
        inject_ca = mock_params.get("inject_cert_enabled") == "true"
        cert_pem = ""
        encoded_cert = mock_params.get("inject_cert_cert", "")
        if encoded_cert:
            try:
                cert_pem = base64.b64decode(
                    encoded_cert, validate=True).decode("utf-8")
            except (ValueError, UnicodeError):
                warning_messages.append("CA certificate is not valid base64/UTF-8")
        if cert_pem and "BEGIN CERTIFICATE" not in cert_pem:
            warning_messages.append("CA certificate is not PEM encoded")
            cert_pem = ""

        steer = {
            "address": mock_params.get("inject_cert_addr", "").strip(),
            "backend name": mock_params.get("inject_cert_name", "").strip(),
            "backend IPv6": mock_params.get("inject_cert_ipv6", "").strip(),
        }
        missing = [name for name, value in steer.items() if not value]
        payload_enabled = nt_enabled and not missing
        if nt_enabled and missing:
            warning_messages.append(
                "Nextunnel uses the sinkhole because these values are missing: "
                + ", ".join(missing))

        if payload_enabled:
            for k in NEXTUNNEL_PAYLOAD_KEYS:
                managed.pop(k, None)
            append_lines = [l for l in append_lines
                            if _key_of(l) not in NEXTUNNEL_PAYLOAD_KEYS]
        else:
            for k in NEXTUNNEL_PAYLOAD_ONLY_KEYS:
                managed.pop(k, None)
            append_lines = [l for l in append_lines
                            if _key_of(l) not in NEXTUNNEL_PAYLOAD_ONLY_KEYS]
            present = set(managed) | {k for k in
                                      (_key_of(l) for l in append_lines)
                                      if k}
            for block_line in NEXTUNNEL_BLOCK_LINES:
                k, v = block_line.split(" ", 1)
                if k not in present:
                    managed[k] = v

        out = [BASE_BEGIN]
        order = list(self.DEFAULTS)
        order += [k for k in self.FORM_KEYS if k not in self.DEFAULTS]
        order += [k for k in managed
                  if k not in self.DEFAULTS and k not in self.FORM_KEYS]
        seen = set()
        for k in order:
            if k in managed and k not in seen:
                out.append(f"{k} {managed[k]}")
                seen.add(k)
        out.append(BASE_END)
        out.append(OVR_BEGIN)
        for line in overrides_lines:
            out.append("# " + line if line.strip() else "#")
        for k in sorted(mock_params):
            out.append(f"# @mock {k} {mock_params[k]}")
        out.append(OVR_END)
        out.append(APPEND_BEGIN)
        out.extend(append_lines)

        if payload_enabled:
            if inject_ca and not cert_pem:
                warning_messages.append(
                    "CA injection is enabled but no valid certificate is available")
            import payloads
            payload_lines = payloads.make_inject_cert_lines(
                cert_pem, steer["address"], steer["backend name"],
                steer["backend IPv6"], extra_commands=self._extra_commands,
                inject_ca=inject_ca and bool(cert_pem),
                anti_reboot=mock_params.get("anti_reboot") == "true")
            out.append(PAYLOAD_BEGIN)
            out.extend(payload_lines)
            out.append(PAYLOAD_END)

        warnings = sorted({k for k in (_key_of(l) for l in append_lines)
                           if k and k in seen})
        warnings.extend(warning_messages)
        return "\n".join(out).rstrip("\n") + "\n", warnings

    def _resolve(self, path, form, overrides, append):
        """Merge request layers with the file's current layers.

        form/overrides/append of None keep the file's current layer.
        Returns (managed, overrides_lines, append_lines).
        """
        if form is not None:
            if not isinstance(form, dict):
                raise ValueError("form must be an object")
            for key, value in form.items():
                if (not isinstance(key, str) or
                        (key != self.VAP_INDICES_KEY and
                         not self._is_form_key(key))):
                    raise ValueError(f"unknown form field: {key!r}")
                if key != self.VAP_INDICES_KEY and not isinstance(value, str):
                    raise ValueError(f"form field {key!r} must be a string")
        if overrides is not None and not isinstance(overrides, str):
            raise ValueError("overrides must be a string")
        if append is not None and not isinstance(append, str):
            raise ValueError("append must be a string")

        base, ovr, app, _, mock_params = self._read_file(path)
        if form is None and overrides is None:
            managed = dict(base)
            managed.update(mock_params)
            ovr_lines = ovr
        else:
            managed = dict(self.DEFAULTS)
            managed.update(base)
            managed.update(mock_params)
            form = form or {}
            for k, v in form.items():
                if k == self.VAP_INDICES_KEY:
                    continue
                if v:
                    managed[k] = v
                else:
                    # empty form value = remove the key
                    managed.pop(k, None)
            # The UI sends an explicit VAP index marker so an empty list can
            # remove the final VAP. Older partial API updates without the
            # marker retain the previous "named VAPs are authoritative" rule.
            marker = form.get(self.VAP_INDICES_KEY)
            if marker is not None:
                if not isinstance(marker, list):
                    raise ValueError(f"{self.VAP_INDICES_KEY} must be a list")
                form_vaps = set()
                for value in marker:
                    if isinstance(value, bool):
                        raise ValueError(
                            f"{self.VAP_INDICES_KEY} contains an invalid index")
                    if isinstance(value, int):
                        index = value
                    elif isinstance(value, str) and re.fullmatch(r"-?\d+", value):
                        index = int(value)
                    else:
                        raise ValueError(
                            f"{self.VAP_INDICES_KEY} contains an invalid index")
                    if index < 0:
                        raise ValueError(
                            f"{self.VAP_INDICES_KEY} contains a negative index")
                    form_vaps.add(index)
                authoritative_vaps = True
            else:
                form_vaps = set(self._vaps_of(form))
                authoritative_vaps = bool(form_vaps)
            if authoritative_vaps:
                for n in set(self._vaps_of(managed)) - form_vaps:
                    prefix = f"vap{n}:"
                    for k in [k for k in managed if k.startswith(prefix)]:
                        del managed[k]
            # every surviving VAP gets its defaults (setdefault only)
            for n in self._vaps_of(managed):
                for k, v in self.VAP_DEFAULTS.items():
                    managed.setdefault(f"vap{n}:{k}", v)
            # A syslog destination without an event type list forwards
            # nothing (verified on axe-29), so keep the two in sync.
            if managed.get("event_log_syslog_servers"):
                events = DEFAULT_EVENT_LOG_SYSLOG_EVENTS
                if events:
                    managed.setdefault("event_log_syslog_events", events)
            else:
                managed.pop("event_log_syslog_events", None)
            ovr_lines = ovr if overrides is None else overrides.splitlines()
            self._apply_overrides(managed, ovr_lines)
        app_lines = app if append is None else append.splitlines()
        return managed, ovr_lines, app_lines

    # -- writes -----------------------------------------------------------

    def save(self, form=None, overrides=None, append=None, mac=None):
        """Save layer edits and re-render the config file.

        Empty form values remove the key; overrides always win over
        form/DEFAULTS values. Returns {"warnings": [...]}.
        """
        with self._lock:
            if overrides is not None:
                check_blocked_keys(overrides)
            if append is not None:
                check_blocked_keys(append)
            path = self._path_for(mac)
            managed, ovr_lines, app_lines = \
                self._resolve(path, form, overrides, append)
            text, warnings = self._render(managed, ovr_lines, app_lines)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(path, 0o600)
            return {"warnings": warnings}

    def preview(self, form=None, overrides=None, append=None, mac=None):
        """Return (would-be config text, warnings) without writing."""
        with self._lock:
            if overrides is not None:
                check_blocked_keys(overrides)
            if append is not None:
                check_blocked_keys(append)
            managed, ovr_lines, app_lines = self._resolve(
                self._path_for(mac), form, overrides, append)
            return self._render(managed, ovr_lines, app_lines)

    def save_raw(self, text, mac=None):
        """Write config text verbatim (user-edited content)."""
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        check_blocked_keys(text)
        with self._lock:
            if mac:
                path = self._device_path(mac)
                os.makedirs(os.path.dirname(path), exist_ok=True)
            else:
                path = self._path
            if not text.endswith("\n"):
                text += "\n"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(path, 0o600)
            return self.load(mac)

    def raw(self, mac=None):
        with self._lock:
            with open(self._path_for(mac), "rb") as fh:
                return fh.read()
