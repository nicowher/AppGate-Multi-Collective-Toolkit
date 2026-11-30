"""NTP appliance PUT helpers (mixin on AppGateClient)."""
from __future__ import annotations

import copy
import sys
from typing import Any, Dict, List

from config import (
    NTP_PUT_ALLOWED,
    DEBUG,
    NTP_HEX_KEY_TYPES,
    NTP_KEY_HEX_PREFIX,
    NTP_KEYED_VERSION,
    NTP_SHA384_MIN_PEER,
    NTP_VERSION_MIN_PEER,
    NTP_WEAK_KEY_TYPES,
)
from core.utils import canonical_ntp_key_type, cnsa_strict, ntp_key_error, write_replaced_snapshot


def _peer_major(client: Any) -> int:
    """The Controller's peer API version as a number, 0 when unknown."""
    try:
        return int(str(getattr(client, "api_version", "") or "0"))
    except ValueError:
        return 0


class NtpMixin:
    """Menu 5 NTP reads and PUTs. Mixed into AppGateClient so it reuses that client's token, CA pin and If-Match handling."""
    @staticmethod
    def _ntp_key_for_api(entry: Dict[str, Any]) -> Dict[str, Any]:
        """6.7 GET shape: ntp.servers[].hostname, optional keyType/keyNo/key (SHA256/384/512 keys get HEX:)."""
        host = str(entry.get("hostname") or "").strip()
        out: Dict[str, Any] = {"hostname": host}
        key_type = str(entry.get("keyType") or "").strip()
        key_no = entry.get("keyNo")
        key = str(entry.get("key") or "").strip()
        # Same rule as the load and the prompt, checked again in case a caller
        # builds rows another way. Normally the load has already refused a bad row.
        problem = ntp_key_error(host, key_type, "" if key_no in (None, "") else str(key_no), key)
        if problem:
            raise ValueError(problem)
        if key_type:
            mapped = canonical_ntp_key_type(key_type)
            if mapped in NTP_WEAK_KEY_TYPES:
                # Only reached in LAB_MODE: ntp_key_error refuses these otherwise.
                print(f"      WARNING: NTP keyType {mapped} is not DISA/CNSA (use SHA512 or SHA384). hostname={host}", file=sys.stderr)
            elif mapped == "SHA256" and cnsa_strict() and DEBUG:
                # The operator warning is printed once per server in the menu 5
                # preview, before the confirm. Here it would repeat for every box
                # after the confirm, so it is a DEBUG trace only.
                print(f"      DEBUG ntp: keyType SHA256 for {host} is below CNSA 2.0", file=sys.stderr)
            out["keyType"] = mapped
        if key_no not in ("", None):
            try:
                out["keyNo"] = int(key_no)
            except (TypeError, ValueError):
                out["keyNo"] = key_no
        if key:
            prefix = NTP_KEY_HEX_PREFIX
            if canonical_ntp_key_type(out.get("keyType") or key_type) in NTP_HEX_KEY_TYPES and not key.upper().startswith(prefix.upper()):
                key = prefix + key
            out["key"] = key
        return out

    @staticmethod
    def _ntp_hostname(entry: Any) -> str:
        """A server comes back as a bare string or an object with hostname. Both forms must compare the same in the add and merge path."""
        if isinstance(entry, str):
            return entry.strip()
        if isinstance(entry, dict):
            return str(
                entry.get("hostname") or entry.get("src") or entry.get("server") or ""
            ).strip()
        return ""

    @staticmethod
    def _ntp_list_from_appliance(appliance: Dict[str, Any]) -> List[Any]:
        """6.7: appliance.ntp.servers is the list (ntp is an object)."""
        raw = appliance.get("ntp")
        if isinstance(raw, dict) and isinstance(raw.get("servers"), list):
            return raw["servers"]
        if isinstance(raw, list):
            return raw
        for key in ("ntpServers", "ntpServer"):
            legacy = appliance.get(key)
            if isinstance(legacy, list):
                return legacy
        return []

    def peek_ntp(self, appliance_id: str) -> List[str]:
        """Hostnames currently on the appliance (no keys)."""
        appliance = self._get_appliance(appliance_id)
        raw = appliance.get("ntp")
        servers = self._ntp_list_from_appliance(appliance)
        if DEBUG:
            print(
                f"      DEBUG ntp GET: type={type(raw).__name__} n={len(servers)}",
                file=sys.stderr,
            )
        return [h for h in (self._ntp_hostname(x) for x in servers) if h]

    def peek_ntp_state(self, appliance_id: str) -> List[Dict[str, Any]]:
        """Hostname plus key slot, not the key. Dry run must see a key change."""
        appliance = self._get_appliance(appliance_id)
        out = []
        for row in self._ntp_list_from_appliance(appliance):
            if not isinstance(row, dict):
                continue
            host = self._ntp_hostname(row)
            if not host:
                continue
            key_no = row.get("keyNo")
            out.append(
                {
                    "hostname": host.lower(),
                    "keyType": str(row.get("keyType") or ""),
                    "keyNo": "" if key_no in ("", None) else str(key_no),
                    "has_key": bool(row.get("key")),
                }
            )
        return out

    def update_ntp_servers(
        self,
        appliance_id: str,
        servers: List[Dict[str, Any]],
        *,
        overwrite: bool,
        snapshot_label: str = "",
    ) -> List[Dict[str, Any]]:
        """PUT appliance.ntp so cz-configd applies (survives reboot)."""
        for s in servers:
            if canonical_ntp_key_type((s or {}).get("keyType")) == "SHA384" and _peer_major(self) < NTP_SHA384_MIN_PEER:
                # The v24 API has no SHA384 NTP key type; the Controller would refuse the PUT.
                raise ValueError(
                    f"NTP keyType SHA384 for {s.get('hostname')} needs a v{NTP_SHA384_MIN_PEER} Controller "
                    f"(this one is v{self.api_version}); use SHA512"
                )
        appliance = self._get_appliance(appliance_id)
        original = copy.deepcopy(appliance)
        self.note_rollback(appliance_id, original, NTP_PUT_ALLOWED, "NTP servers")
        existing_list = self._ntp_list_from_appliance(appliance)
        desired = [self._ntp_key_for_api(s) for s in servers if self._ntp_hostname(s)]
        if _peer_major(self) >= NTP_VERSION_MIN_PEER:
            # 7.0+: a keyed server needs NTP version 4 in the same PUT as the key
            # (there is no appliance customization to add it on these boxes).
            for row in desired:
                if row.get("key") and row.get("keyType"):
                    row["version"] = int(NTP_KEYED_VERSION)
        if overwrite:
            write_replaced_snapshot(
                "ntp",
                snapshot_label or str(original.get("name") or appliance_id),
                original,
                only=NTP_PUT_ALLOWED,
            )
            # Overwrite replaces the list, but a field the toolkit does not manage
            # on a server it keeps (for example a version set in the Admin UI) is
            # carried over instead of silently dropped.
            managed = ("hostname", "key", "keyType", "keyNo")
            old_by_host = {
                self._ntp_hostname(item).lower(): item
                for item in existing_list
                if isinstance(item, dict) and self._ntp_hostname(item)
            }
            merged = []
            for row in desired:
                old = old_by_host.get(row["hostname"].lower(), {})
                extra = {k: v for k, v in old.items() if k not in managed and k not in row}
                merged.append({**extra, **row})
        else:
            by_host: Dict[str, Any] = {}
            for item in existing_list:
                host = self._ntp_hostname(item)
                if host:
                    by_host[host.lower()] = item if isinstance(item, dict) else {"hostname": host}
            for item in desired:
                host = item["hostname"].lower()
                if host in by_host and isinstance(by_host[host], dict):
                    # A hostname-only row means the old key is no longer wanted.
                    if not any(k in item for k in ("key", "keyType", "keyNo")):
                        for k in ("key", "keyType", "keyNo"):
                            by_host[host].pop(k, None)
                    by_host[host].update(item)
                else:
                    by_host[host] = item
            merged = list(by_host.values())
        for row in merged:
            if not isinstance(row, dict):
                continue
            raw = str(row.get("keyType") or "").strip()
            # Rows kept from the appliance too: "SHA" there is SHA-1 and is refused like SHA1.
            if canonical_ntp_key_type(raw) in NTP_WEAK_KEY_TYPES:
                raise ValueError(f"NTP keyType {raw} is not allowed")
        appliance.pop("ntpServers", None)
        appliance.pop("ntpServer", None)
        ntp_obj = appliance.get("ntp")
        if not isinstance(ntp_obj, dict):
            ntp_obj = {}
        ntp_obj["servers"] = merged
        appliance["ntp"] = ntp_obj
        if DEBUG:
            safe = [
                {
                    "hostname": self._ntp_hostname(x),
                    "keyType": x.get("keyType") if isinstance(x, dict) else "",
                    "keyNo": x.get("keyNo") if isinstance(x, dict) else "",
                    "has_key": bool(isinstance(x, dict) and x.get("key")),
                    "version": x.get("version") if isinstance(x, dict) else None,
                }
                for x in merged
            ]
            print(
                f"      DEBUG ntp PUT ntp.servers={safe!r}",
                file=sys.stderr,
            )
        body = self._sanitize_appliance_for_put(appliance)
        self._assert_put_safe(
            original,
            body,
            allowed=NTP_PUT_ALLOWED,
            what="NTP servers",
        )
        self._put_appliance_body(body, what="NTP servers")
        return merged

    def strip_ntp_keys(self, appliance_id: str) -> bool:
        """Remove a key the Controller's GET returned, so it is not left readable there. True only when a PUT removed one.

        The Controller does not return NTP keys on GET today, so this is
        normally a no-op (False). The caller reports a removal only on True.
        """
        appliance = self._get_appliance(appliance_id)
        original = copy.deepcopy(appliance)
        servers = self._ntp_list_from_appliance(appliance)
        removed = False
        for row in servers:
            if isinstance(row, dict) and row.pop("key", None) not in (None, ""):
                removed = True
        if not removed:
            return False
        ntp_obj = appliance.get("ntp")
        if not isinstance(ntp_obj, dict):
            ntp_obj = {}
        ntp_obj["servers"] = servers
        appliance["ntp"] = ntp_obj
        body = self._sanitize_appliance_for_put(appliance)
        self._assert_put_safe(original, body, allowed=NTP_PUT_ALLOWED, what="NTP keys")
        self._put_appliance_body(body, what="NTP keys")
        return True

