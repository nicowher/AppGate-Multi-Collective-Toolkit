import sys
import warnings

# ============================================================================
# SNMPv3 Algorithm Configuration
# ============================================================================
# Why SHA-512 + AES-256: SHA-512 is the strongest hash this SNMPv3 path and
# current SolarWinds can both do. Privacy stays AES-256 CFB (not GCM).
# CNSA 2.0 also wants AES-GCM, which this appliance SNMP stack does not offer.
# These are the defaults for an SNMP user that sets no auth_protocol / priv_protocol
# of its own (credentials.json snmp_users). One table, core/snmp_model.py, gives
# every path its spelling, so createUser, RFC 3414 localization and the walk
# client always agree for each user:
#   1. createUser line (api/snmp.py)
#   2. RFC 3414 localization (core/snmp_hashgen.py)
#   3. walk client (core/snmp_validate.py / tools/snmp_walk.py)
#
# If you still see "Wrong SNMP PDU digest" after a password change, it is
# usually stale usmUser in /var/lib/snmp (step 7), not these algorithm names.
# A monitoring system that needs other algorithms (another org's SolarWinds) gets
# them on its own user: auth_protocol / priv_protocol in that snmp_users entry
# (MD5, SHA-1 and DES only with LAB_MODE on). RFC 3414 localization uses the
# hash that belongs to SNMP_AUTH_PROTOCOL (core/snmp_model.py), so there is no
# separate hash setting to keep in step.
# ============================================================================
SNMP_AUTH_PROTOCOL = "SHA512"
SNMP_PRIV_PROTOCOL = "AES256"
# CNSA 2.0 / DISA: do not localize with MD5 or SHA-1.
ALLOWED_HASH_ALGOS = ("sha256", "sha384", "sha512")
# RFC 3414 floor is 8. DISA SNMP STIG often wants 15 — raise here for those sites.
# Floor 8 (RFC 3414). LAB_MODE at bottom overwrites SNMP_MIN_PASSPHRASE_LEN (STIG=15 when off).
SNMP_MIN_PASSPHRASE_LEN_LAB = 8
SNMP_MIN_PASSPHRASE_LEN_STIG = 15
SNMP_MIN_PASSPHRASE_LEN = SNMP_MIN_PASSPHRASE_LEN_LAB
# RFC 3414 password-to-key expansion (1 MiB).
RFC3414_KDF_LEN = 1048576
# DISA: do not leave SNMPv1/v2c community strings in the pushed config.
STRIP_V1V2_COMMUNITIES = True

def silence_third_party_warnings() -> None:
    """Hide pysnmp/cryptography CFB noise unless DEBUG is on.

    The warning is CryptographyDeprecationWarning (UserWarning), not
    DeprecationWarning — a DeprecationWarning filter never matched.
    """
    if DEBUG:
        return
    try:
        from cryptography.utils import CryptographyDeprecationWarning
    except ImportError:
        CryptographyDeprecationWarning = UserWarning
    warnings.filterwarnings(
        "ignore",
        message=r".*CFB has been moved to cryptography\.hazmat\.decrepit.*",
        category=CryptographyDeprecationWarning,
    )


def warn_insecure_transport() -> None:
    """LAB_MODE on: warning only, never blocks. Off: no prompt here. CA pin runs at login."""
    silence_third_party_warnings()
    from core.color import warn

    if LAB_MODE:
        print(
            f"{warn('WARNING', stream=sys.stderr)}: LAB_MODE=True — SSH host-key checks off; STIG new-password skipped.",
            file=sys.stderr,
        )
    if insecure_api_enabled():
        print(
            f"{warn('WARNING', stream=sys.stderr)}: INSECURE_API=True — Controller CA file not required; API certificate is not verified.",
            file=sys.stderr,
        )
    if API_TRUST_SYSTEM_STORE and not insecure_api_enabled():
        print(
            f"{warn('WARNING', stream=sys.stderr)}: API_TRUST_SYSTEM_STORE=True — every root in this computer's "
            "certificate store is trusted for the Controller API, not only the certs/ file.",
            file=sys.stderr,
        )
    if DEBUG:
        print(
            f"{warn('WARNING', stream=sys.stderr)}: DEBUG=True — hostnames, engine IDs, and hash lengths print "
            "to the console (no passwords/tokens). Set DEBUG=False for production.",
            file=sys.stderr,
        )


SSH_PORT = 22
# Production (SSH_STRICT_HOST_KEY) requires this path or credentials ssh_host_keys.
# Empty does not trust ~/.ssh/known_hosts. Lab mode does not require a store.
SSH_KNOWN_HOSTS = ""
# Unix mode for new known_hosts (owner read/write). Windows ignores most bits.
SSH_KNOWN_HOSTS_MODE = 0o600
# Parallel SSH sessions (engine-ID pass and later USM purge pass).
SSH_CONCURRENCY = 5
# Stay under the appliance SSHBRUTE hit count (10 / 300s) so a wrong password fails before lockout.
SSH_AUTH_FAIL_CAP = 8
# Parallel SNMP walks (menu 2 inventory + menu 1 step 8). One validator per worker.
WALK_CONCURRENCY = 5
# Lab troubleshooting: full JSON dump to the console at end of run (no passwords/tokens).
# DISA: keep False in production so engine IDs / inventory stay off the console.
DEBUG = False
# Write timestamped reports/*.json; console dump only if DEBUG is on.
WRITE_RUN_REPORT = True
# Full-screen menus: clear the window before the main menu and each menu C / S page
# (scrollback kept). Off by itself when not a terminal, without escape codes, or with DEBUG on.
MENU_CLEAR_SCREEN = True
# How many reports of each type (and pre-change folders under reports/replaced)
# to keep; the oldest are deleted when a new one is written. 0 keeps every one.
# Reports hold site data (hostnames, addresses, pre-change configs), so they
# should not pile up on the operator's PC.
REPORT_KEEP = 50
# Unix mode for new report files (owner read/write only). Windows ignores most bits.
REPORT_FILE_MODE = 0o600
# When True: preview still runs, Apply is not offered. False: preview, then Apply.
DRY_RUN = False
# When True: menu 1 live push skips step 8 walk. Menu 2 is unchanged.
SKIP_CREDENTIAL_WALK = False
# API only. Does not change SSH host keys or STIG checks. Default off.
# True: do not require certs/<host>.pem and do not verify the Controller cert.
# Works in a release zip too (menu S asks y then YES; every start warns).
INSECURE_API = False
# Trust the Controller API the way sdpctl does (api/sdpctl_trust.py): every root
# in this computer's certificate store plus each Controller's certs/ file, which
# then becomes optional. On a domain host that includes the enterprise root, and
# the root of a TLS-inspection device, which can then read the API traffic.
# Weaker than one pinned CA per Controller, so off by default; menu S asks
# before turning it on, and while on a WARNING stays under the menu header and
# run reports record it.
API_TRUST_SYSTEM_STORE = False
# CNSA-grade crypto only, for SSH and the Controller API. On by default: live runs
# against both v24 and v25 collectives connected under it. A box or Controller that
# cannot meet it fails to connect, with a reason; set False only for such a box. SSH allows
# aes256-ctr/aes256-gcm, hmac-sha2-512, P-384/P-521 or DH group16+ key exchange,
# P-384/P-521 or rsa-sha2-512 host keys (RSA 3072 bits or more). The API uses
# TLS 1.2 with ECDHE AES-256-GCM-SHA384 on P-384. AppGate documents SSH ciphers as
# aes*-ctr only, so aes256-ctr is what an appliance will normally negotiate.
CNSA_STRICT = True
# Folder of hand-placed Controller CA PEMs. File name is the dialed host.
CA_DIRNAME = "certs"
# Menu 6 replace: abort (E20) if this workstation would not match new SSH allowSources.
ALLOW_SOURCES_LOCKOUT_SSH = True
# Menu 6 replace: abort (E20) if this workstation would not match new Admin/API or SPA/HTTPS rules.
ALLOW_SOURCES_LOCKOUT_HTTPS = True
# Extra IPs or CIDRs that must still match those same rules. This host cannot see them.
ALLOW_SOURCES_PROTECTED = ()
# Menu 6 asks before applying a prefix shorter than these (a very large range).
ALLOW_SOURCES_WIDE_V4 = 8
ALLOW_SOURCES_WIDE_V6 = 16
# Directory for run-*.json / dryrun-*.json / walk-*.json (under repo root).
REPORTS_DIRNAME = "reports"
SNMPD_STOP_RETRIES = 5
# Seconds between snmpd stop polls (step 7 must see a dead daemon before sed).
SNMPD_STOP_POLL_SEC = 1
USM_SED_RETRIES = 3
USM_RECREATE_WAITS = 5
# Truncate API/SSH/walk error bodies so we never dump a full token-bearing payload.
LOGIN_BODY_PREVIEW = 300
API_ERROR_BODY_PREVIEW = 500
# Seconds a successful appliance PUT reply (the full updated appliance, per the
# AppGate API) may stand in for the next GET of that appliance in this run. It
# saves a GET per later step (menu 1 pins, pushes and strips the key on the same
# box). Longer reuse widens the window in which another admin's edit could be
# overwritten. Off (0, always GET) until a live test shows the Controller refuses
# a stale If-Match with 409 or 412; the AppGate API does not document it. Then a
# short value such as 30 is reasonable.
APPLIANCE_PUT_REUSE_SEC = 0
# Seconds the preview's GET of an appliance may stand in for the live step's
# GET of the same appliance (once, and only when it carries a version or ETag
# for If-Match). It saves one Controller round trip per box after the preview.
# Same caveat as APPLIANCE_PUT_REUSE_SEC: off (0) until a live test shows the
# Controller refuses a PUT whose If-Match is stale (409 or 412).
APPLIANCE_GET_REUSE_SEC = 0
# DEBUG-only reply snippets (version probe, status retry): short, and redacted first.
DEBUG_BODY_PREVIEW = 160
SSH_LOG_PREVIEW = 300
WALK_ERROR_PREVIEW = 500
# Summary banner width (step 8 human table).
SUMMARY_WIDTH = 60
# Inventory table hostname column (step 2).
INVENTORY_NAME_WIDTH = 30
# Inventory table SSH address column cap. A longer FQDN is cut with "…" so the row stays on one line.
INVENTORY_ADDR_WIDTH = 40
# pip download of vendor wheels is slower than a single install.
VENDOR_DOWNLOAD_TIMEOUT = 300
# RFC 3411 engine ID is 5–32 octets. Type-3 MAC IDs are 11.
ENGINE_ID_MIN_OCTETS = 5
ENGINE_ID_MAX_OCTETS = 32
# Accepted answers for yes/no prompts (Add another Controller, Walk another IP).
YES_ANSWERS = ("y", "yes")
NO_ANSWERS = ("n", "no")
# CLI menu first-arg aliases → 1 SNMP | 2 walk | 3 acas | 4 cz-password | 5 ntp | 6 allow-sources | c credentials | s settings | d deps | u pip-upgrade | q quit
MENU_CHOICE_ALIASES = {
    "1": "1",
    "configure": "1",
    # "credential(s)" names menu C (Credentials), not menu 1; menu 1 is "snmp".
    "snmp": "1",
    "snmp-config": "1",
    "snmp-credential": "1",
    "snmp-credentials": "1",
    "main": "1",
    # Menu 2 is the SNMP walk (next to SNMP configuration); menu 3 is ACAS scan prep.
    "2": "2",
    "walk": "2",
    "snmp-walk": "2",
    "snmpwalk": "2",
    "3": "3",
    "acas": "3",
    "harden": "3",
    "unharden": "3",
    "reharden": "3",
    "deharden": "3",
    "4": "4",
    "password": "4",
    "passwd": "4",
    "cz-password": "4",
    "ssh-password": "4",
    "5": "5",
    "ntp": "5",
    "6": "6",
    "allow": "6",
    "allowed": "6",
    "allowed-sources": "6",
    "allow-sources": "6",
    "7": "7",
    "stig": "7",
    "stig-harden": "7",
    # C = credentials (menu C, credentials.json), S = settings (menu S, config.py).
    "c": "c",
    "credential": "c",
    "credentials": "c",
    "creds": "c",
    "setup": "c",
    "setup-credentials": "c",
    "edit-credentials": "c",
    "s": "s",
    "config": "s",
    "configure-settings": "s",
    "settings": "s",
    "d": "d",
    "deps": "d",
    "download": "d",
    "download-deps": "d",
    "u": "u",
    "update": "u",
    "upgrade": "u",
    "update-deps": "u",
    "pip-update": "u",
    "q": "q",
    "quit": "q",
    "exit": "q",
}
# 6.7 health values we will not SSH or configure. "error" is allowed (still push).
APPLIANCE_SKIP_STATUS = (
    "offline",
    "not active",
    "not_active",
    "inactive",
    "warning",
)
# Read-only tools (menu 2 walk) set aside only boxes that cannot answer. A walk
# changes nothing, and a box at "warning" usually still answers SNMP, so a fleet
# that is all at warning still walks without an include step. Tools that change
# a box keep APPLIANCE_SKIP_STATUS: a box at warning may be mid-sync.
APPLIANCE_SKIP_STATUS_READONLY = (
    "offline",
    "not active",
    "not_active",
    "inactive",
)
# Minutes after an appliance change in which a "warning" or "busy" health is noted as
# probably the short sync every change causes (the box is still set aside; the note
# only helps decide whether to include it).
HEALTH_RECENT_CHANGE_MIN = 10
# Safe for snmpd.conf lines and remote sed (DISA: no metacharacters).
# 1-32 characters: USM user names are 1-32 octets (RFC 3414); snmpd refuses longer ones.
SNMP_NAME_RE = r"^[A-Za-z0-9_.-]{1,32}$"
# Keys searched in GET /appliances/status JSON (not metrics like volume).
HEALTH_STATUS_MAX_DEPTH = 4
HEALTH_STATUS_KEYS = (
    "status",
    "health",
    "overallStatus",
    "applianceStatus",
    "state",
)

# ============================================================================
# SNMP Defaults
# ============================================================================
DEFAULT_SNMP_PORT = 161
ETH_IFACE = "eth0"
ENGINE_ID_TYPE = 3
APPLIANCE_LIST_PAGE = 50
APPLIANCE_LIST_MAX = 10000
# 6.3+ health endpoint (replaces removed /admin/stats/appliances).
APPLIANCE_STATUS_PATH = "/appliances/status"
APPLIANCE_FUNCTION_NAMES = (
    "controller",
    "gateway",
    "logServer",
    "logForwarder",
    "portal",
    "connector",
    "metricsAggregator",
    "connectionBroker",
    # 7.x (peer 25) appliance function.
    "telemetryAggregator",
)
# GUI Allowed Sources → appliance JSON parent. spa and https both use clientInterface.
ALLOW_SOURCES_SLOT_PARENT = {
    "ssh": "sshServer",
    "spa": "clientInterface",
    "admin": "adminInterface",
    "https": "clientInterface",
    "ping": "ping",
    "snmp": "snmpServer",
}
# Fields each change may touch: the PUT guard, the rollback restore and the
# pre-change backup all read these, so they are defined once.
SNMP_PUT_ALLOWED = ("snmpServer.snmpd.conf", "snmpServer.enabled")
NTP_PUT_ALLOWED = ("ntp", "ntpServers", "ntpServer")
ALLOW_SOURCES_PUT_ALLOWED = tuple(
    f"{p}.allowSources" for p in sorted(set(ALLOW_SOURCES_SLOT_PARENT.values()))
)
# Console labels when DEBUG is off (API parent names stay in DEBUG dumps).
ALLOW_SOURCES_PARENT_LABEL = {
    "sshServer": "SSH",
    "clientInterface": "SPA/HTTPS",
    "adminInterface": "Admin/API",
    "ping": "Ping",
    "snmpServer": "SNMP",
}
SNMP_WALK_OID = "1.3.6.1.2.1.1"
SNMPWALK_PROBE_TIMEOUT = 4
SNMPWALK_RETRIES = 1
CREDENTIALS_FILENAME = "credentials.json"
# Menu C copies the old credentials.json here before each save (project root,
# owner-only, gitignored). Each copy holds every secret, so only the newest
# CREDENTIALS_BACKUP_KEEP are kept.
CREDENTIALS_BACKUP_DIR = "Old credentials"
CREDENTIALS_BACKUP_KEEP = 10

SNMP_PERSISTENT_CONF = "/var/lib/snmp/snmpd.conf"
SNMP_PERSISTENT_CONF_ALT = "/var/net-snmp/snmpd.conf"

# Fallback Accept until GET /admin/version. 6.7 is 24; 7.0 is 25.
APPGATE_API_VERSION = "24"
APPGATE_ADMIN_PORT = 8443
APPGATE_ADMIN_PREFIX = "/admin"
APPGATE_PROVIDER = "local"
# Do not fall back to IP on these (credentials/ACL, not a bad FQDN).
API_AUTH_FAIL_CODES = (401, 403)

# ============================================================================
# Timeouts (seconds)
# ============================================================================
# WAN-safe: 8s covers satellite/DoD RTT; 3s prime skips dead NICs.
# A Ctrl+C this soon after the one before it is taken as the same key press
# (key repeat, or Windows delivering it twice) and ignored while the menu
# waits for a box still being changed in the background.
CTRL_C_REPEAT_SEC = 1.0
SSH_TIMEOUT = 8
SSH_AUTH_TIMEOUT = 8
# Address search only: how long one unauthenticated host-key read may wait
# before the next address is tried (skip dead overlay IPs quickly).
SSH_PRIME_TIMEOUT = 3
# Seconds the first SSH address (the admin name) gets before the next one (the
# admin IP) is probed too. A healthy box answers well within it, so it still
# costs one connection; a dead name no longer costs the full SSH_PRIME_TIMEOUT.
SSH_PROBE_HEAD_START = 1.0
# SSHBRUTE on a hardened box blocks an address after a few SSH connections in
# a short time (a lab box locked out after about six in two minutes). The
# toolkit counts its own connections per box for the whole session: before a
# run it warns about a box with SSHBRUTE_WARN_AT or more in the last
# SSHBRUTE_WINDOW_SEC seconds and offers to wait, and a timeout right after
# such connections is named as probably SSHBRUTE. Set them to the box's rule.
# The appliance rule seen in the lab (sudo iptables -S SSHBRUTE) is 10 new
# connections in 300 s, then DROP; warning at 7 leaves room for one more run
# (a run makes 1-3 connections). A shorter window forgot connections the box
# still counted, so spaced runs reached the limit with no warning.
SSHBRUTE_WINDOW_SEC = 300
SSHBRUTE_WARN_AT = 7
# cz-configd restart (ACAS harden) can outlast a normal SSH command.
ACAS_SSH_TIMEOUT = 60
# Harden restarts cz-configd in the background and exits, so the service is
# still stopping or starting when the script returns. The recheck polls it on
# the box for up to this many seconds, every ACAS_CZCONFIGD_POLL seconds,
# instead of reading it once and calling a box that is still starting failed.
ACAS_CZCONFIGD_WAIT = 60
ACAS_CZCONFIGD_POLL = 2
# ACAS unharden is SSH overlay only (API would persist STIG-hostile state).
ACAS_SUDOERS_DROPIN = "/etc/sudoers.d/cz-acas-scan"
ACAS_SCAP_HOME = "/home/svc-acas"
ACAS_IPTABLES_CHAIN = "SSHBRUTE"
ACAS_IPTABLES_BINS = ("iptables", "ip6tables")
ACAS_CZCONFIGD_UNIT = "cz-configd.service"
ACAS_BANNER_TTY_GUARD = "if [ -t 0 ]; then"
ACAS_BANNER_FILE = "/etc/profile.d/ssh_confirm.sh"
ACAS_SUDOERS_FILE = "/etc/sudoers"
ACAS_SUDOERS_MARK_BEGIN = "# BEGIN ACAS-SCAN"
ACAS_SUDOERS_MARK_END = "# END ACAS-SCAN"
ACAS_MODES = ("unharden", "deharden", "harden", "reharden")

# ============================================================================
# STIG hardening (menu 7)
# ============================================================================
# Seconds the hardening script may take on one box (it sets up to 11 cz-config values).
STIG_SSH_TIMEOUT = 180
# Files and folders the STIG customization provides. Checked before anything
# changes: the script stops without them (the customization is assigned in the
# Admin UI, which this menu does not do).
STIG_CUSTOMIZATION_DIR = "/opt/customization"
STIG_BANNER_FILE = "/usr/share/stigdata/dod_banner.txt"
# Kernel options added to kernel/cmdlineOptions, each only when missing.
STIG_KERNEL_OPTIONS = ("audit=1", "module_blacklist=usb_storage")
# The reboot command, as the SOP's hardening script runs it (as root).
STIG_REBOOT_COMMAND = "/sbin/reboot"
# Reboot batches (sdpctl's --max-unavailable): at most this many gateways, and
# this many LogForwarders, per site are rebooted at the same time. Controllers
# always go one at a time, the primary first.
STIG_MAX_UNAVAILABLE = 1
# After a reboot: seconds to see the box go down, then to see it ready again
# (Controller state controller_ready / appliance_ready, not busy, SSH answering).
STIG_DOWN_WAIT = 180
STIG_READY_WAIT = 600
# Seconds between status reads while waiting (sdpctl: 10 s growing to 20 s).
STIG_POLL_MIN = 10
STIG_POLL_MAX = 20
# Seconds to wait for a Controller's maintenance-mode change to complete.
STIG_MAINTENANCE_WAIT = 120
API_TIMEOUT = 12
# Controllers logged in to at the same time in step 1. One that does not answer
# then holds up only itself, not every other collective.
API_LOGIN_CONCURRENCY = 4
SNMPWALK_TIMEOUT = 8
SNMPWALK_DETECT_TIMEOUT = 1
SNMPWALK_HELP_TIMEOUT = 3

# ============================================================================
# SNMP Validation Retries
# ============================================================================
# The appliance SNMP daemon needs time to reload after config push.
# A brief delay + retry tolerance handles this without being excessive.
VALIDATION_RETRY_DELAY = 2
# Step 8 / SNMP-Walk: attempts per FQDN then per IP (NAT: name often fails UDP).
WALK_FQDN_ATTEMPTS = 2
WALK_IP_ATTEMPTS = 2

# ============================================================================
# SNMP Daemon Reload Wait (seconds)
# ============================================================================
# After pushing config, wait this long before validating.
# The appliance's cz-configd must regenerate the running config.
SNMP_RELOAD_DELAY = 4

# ============================================================================
# Package Install Timeouts (seconds)
# ============================================================================
PIP_INSTALL_TIMEOUT = 120
PIP_UPGRADE_TIMEOUT = 300
PKG_INSTALL_TIMEOUT = 300

# ============================================================================
# Toolkit Updater (menu U in a release zip)
# ============================================================================
# Where menu U looks for the latest release. Checked only when the operator
# asks (never at start-up): production hosts may not reach GitHub at all.
UPDATE_GITHUB_REPO = "nicowher/AppGate-Multi-Collective-Toolkit"
# Seconds for each GitHub request (the release list and each download read).
UPDATE_HTTP_TIMEOUT = 30
# Limits on what menu U accepts, so a wrong or hostile file cannot fill the
# disk: the download, the unpacked size, and the number of entries in the zip.
# A release zip is about 20 MB packed and 80 MB unpacked.
UPDATE_MAX_DOWNLOAD_MB = 200
UPDATE_MAX_UNPACKED_MB = 800
UPDATE_MAX_ZIP_ENTRIES = 30000

# ============================================================================
# Offline vendor cache (relative to this repo)
# ============================================================================
# Menu option D / python app/main.py d — then copy app/vendor/ to air-gap hosts.
VENDOR_PACKAGES = ("requests", "paramiko", "pysnmp")
# Python versions the bundled wheels cover. Menu D fetches the builds for every
# minor version from MIN to MAX, so one vendor/ folder runs on each of them.
# The floor is pysnmp's (3.11.5); the ceiling is the newest Python released.
PYTHON_SUPPORTED_MIN = (3, 11, 5)
PYTHON_SUPPORTED_MAX = (3, 15)
# Below this minor version, start-up on Windows warns: python.org no longer
# ships fixed Windows builds for it, and its ssl links OpenSSL 3.0 (end of
# life September 2026), which the Controller API connection uses.
PYTHON_RECOMMENDED_MIN = (3, 14)

# ============================================================================
# Lab / production transport switch (keep at the bottom)
# ============================================================================
# LAB_MODE only (DEBUG stays independent).
# True: accept any SSH host key, SNMP pw min 8, skip STIG cz pw. Does not skip the Controller CA.
# False: reject unknown SSH host keys, SNMP pw min 15, STIG cz pw.
def insecure_api_enabled() -> bool:
    """True when INSECURE_API is set, in a git clone and in a release zip alike.

    A release zip used to ignore it, while menu S still let it be turned on and
    the header read "INSECURE_API on", so the operator could not tell it had no
    effect. The operator owns the choice; the guards are menu S's y-then-YES, a
    WARNING on every start (kept under the menu header) and a note in each run
    report. It never changes SSH host-key checks or the STIG rules.
    """
    return bool(INSECURE_API)


LAB_MODE = False
SSH_STRICT_HOST_KEY = not LAB_MODE
SNMP_MIN_PASSPHRASE_LEN = (
    SNMP_MIN_PASSPHRASE_LEN_LAB if LAB_MODE else SNMP_MIN_PASSPHRASE_LEN_STIG
)
STIG_PASSWORD_MIN_LEN = SNMP_MIN_PASSPHRASE_LEN_STIG
# Pause after cz-config set so SSH login-verify uses the new hash.
CZ_PASSWORD_VERIFY_DELAY = 2
NTP_CUSTOMIZATION_UNIT = "cz-customization.service"
NTP_VERIFY_DELAY = 3
# chrony may not have polled a new server within NTP_VERIFY_DELAY (Reach 0,
# Stratum 0). The verify then checks again every NTP_VERIFY_INTERVAL seconds
# on the same SSH session until it passes or NTP_VERIFY_TIMEOUT seconds have
# passed since the restart. One check after a fixed wait made the result a race.
NTP_VERIFY_TIMEOUT = 30
NTP_VERIFY_INTERVAL = 3
# Tries in a row on which chrony answers "503 No such source" for a server
# before the verify stops waiting for it: chrony has no source to sync with,
# so more time cannot help. 2, not 1, because chrony may still be resolving a
# name right after the restart.
NTP_NO_SOURCE_TRIES = 2
# The appliance customization appends the keyed NTP line to chrony's config
# only when the key is already on the box when cz-customization runs. Menu 5
# pulls the configuration from the Controller first, restarts the
# customization, then looks for "server <host> key <keyNo> ... version <n>"
# here; if it is missing it pulls and restarts again, up to this many times.
NTP_CHRONY_CONF = "/etc/chrony/chrony.conf"
NTP_KEY_LINE_VERSION = "4"
NTP_KEY_LINE_ATTEMPTS = 3
# Seconds to wait after cz-config pull-configuration before restarting
# cz-customization on 6.7, so the pulled key is on the box when the
# customization runs (the first restart was usually too early without it).
NTP_PULL_WAIT = 3
# 6.7 ntp.servers[].key: SHA256 values without this prefix get it prepended.
NTP_KEY_HEX_PREFIX = "HEX:"
# DISA: reject these NTP MAC algorithms when LAB_MODE=False. SHA256 and stronger are allowed.
NTP_WEAK_KEY_TYPES = ("MD5", "SHA1")
# AppGate keyType values the toolkit accepts, by spelling (dashes removed, upper case).
# The AppGate API lists SHA512 on peer v24 and v25, and SHA384 on v25 only; "SHA" is
# SHA-1. CNSA 2.0 wants SHA384 or SHA512, so CNSA_STRICT warns on SHA256.
NTP_KEY_TYPE_MAP = {
    "SHA512": "SHA512",
    "SHA384": "SHA384",
    "SHA256": "SHA256",
    "SHA2": "SHA256",
    "SHA1": "SHA1",
    "SHA": "SHA1",
    "MD5": "MD5",
}
# NTP key types that get the HEX: prefix on the key (chrony reads the key as hex).
NTP_HEX_KEY_TYPES = ("SHA256", "SHA384", "SHA512")
# Lowest peer API version whose NTP keyType list includes SHA384.
NTP_SHA384_MIN_PEER = 25
# 7.0 (peer v25) has a per-server NTP protocol version (ntp.servers[].version,
# 3 or 4). A keyed server needs version 4 there, sent in the same PUT as the
# key; 6.7 (v24) has no such field and gets it from the appliance customization.
NTP_VERSION_MIN_PEER = 25
# From 7.0 (peer v25) GET /appliances/status returns live health only when the
# API user's role has Check Status on Appliance; without it every box reads
# "n/a". 6.7 (v24) returns status without that right.
STATUS_RIGHT_MIN_PEER = 25
NTP_KEYED_VERSION = 4
