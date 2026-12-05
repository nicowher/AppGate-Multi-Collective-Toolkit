"""SNMP appliance PUT helpers (mixin on AppGateClient)."""
from __future__ import annotations

import copy
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from config import (
    SNMP_PUT_ALLOWED,
    ENGINE_ID_TYPE,
    SNMP_NAME_RE,
    STRIP_V1V2_COMMUNITIES,
)
from core.snmp_model import SnmpConfig, build_snmpd_conf, redact_line
from core.reports import write_replaced_snapshot

from .errors import AppliancePutError

_HASH_RE = re.compile(r"^[0-9a-fA-F]+$")


class SnmpMixin:
    """Menu 1 snmpd.conf edits. cz-configd owns that file, so every change is a full appliance PUT, not an SSH edit."""
    @staticmethod
    def _line_dropped(line: str, patterns: tuple) -> bool:
        """Net-SNMP skips leading space. A column-0 match would leave that directive active."""
        text = line.lstrip()
        return any(re.match(pat, text) for pat in patterns)

    @staticmethod
    def _engine_pin_patterns() -> tuple:
        """cz-configd truncates exactEngineID. Leaving a pin in the file fights the type-3 PUT."""
        return (
            r"(?i)^exactEngineID\s+",
            r"(?i)^engineIDType\s+",
            r"(?i)^engineID\s+",
        )

    @staticmethod
    def _community_patterns() -> tuple:
        """These lines are v1/v2c credentials or write access. Match after leading space is stripped."""
        if not STRIP_V1V2_COMMUNITIES:
            return ()
        return (
            r"(?i)^rocommunity6?\b",
            r"(?i)^rwcommunity6?\b",
            r"(?i)^com2sec6?\b",
            r"(?i)^com2sec6?unix\b",
            r"(?i)^authcommunity\b",
            r"(?i)^authuser\b",
        )

    @staticmethod
    def _snmpd_conf(appliance: Dict[str, Any]) -> str:
        """The appliance's snmpd.conf text, or "" when snmpServer is missing, null or not an object.

        A GET can return "snmpServer": null on a box with no SNMP set up;
        .get("snmpServer", {}) then gave None and the next .get raised.
        """
        snmp = appliance.get("snmpServer")
        # print(f"DEBUG snmp: snmpServer type={type(snmp).__name__}")
        return str(snmp.get("snmpd.conf") or "") if isinstance(snmp, dict) else ""

    @staticmethod
    def _snmpd_lines_without_engine_pins(appliance: Dict[str, Any]) -> list:
        """Current snmpd.conf minus engine pins (and v1/v2c lines when STRIP_V1V2_COMMUNITIES is on), so step 3 leaves exactly one engineIDType line."""
        existing_conf = SnmpMixin._snmpd_conf(appliance)
        lines = existing_conf.splitlines() if existing_conf else []
        drop = SnmpMixin._engine_pin_patterns() + SnmpMixin._community_patterns()
        return [line for line in lines if not SnmpMixin._line_dropped(line, drop)]

    @staticmethod
    def _engine_type_pinned(appliance: Dict[str, Any]) -> bool:
        """True when the step 3 PUT would change nothing that matters: SNMP is on and the only engine pin is engineIDType 3.

        Also False while a v1/v2c line is still there with STRIP_V1V2_COMMUNITIES
        on, because the pin PUT is what strips it before step 4.
        """
        snmp = appliance.get("snmpServer")
        if not isinstance(snmp, dict) or not snmp.get("enabled"):
            return False
        lines = str(snmp.get("snmpd.conf") or "").splitlines()
        if any(SnmpMixin._line_dropped(ln, SnmpMixin._community_patterns()) for ln in lines):
            return False
        pins = [ln for ln in lines if SnmpMixin._line_dropped(ln, SnmpMixin._engine_pin_patterns())]
        return len(pins) == 1 and re.fullmatch(rf"(?i)engineIDType\s+{ENGINE_ID_TYPE}", pins[0].strip()) is not None

    def engine_id_type3_set(self, appliance_id: Optional[str] = None) -> bool:
        """Preview, read-only: whether step 3 would find engineIDType 3 already pinned (see _engine_type_pinned)."""
        return self._engine_type_pinned(self._get_appliance(appliance_id))

    def ensure_engine_id_type3(self, appliance_id: Optional[str] = None) -> bool:
        """Pin engineIDType via API before SSH reads oldEngineID. Returns True when it PUT, False when already pinned.

        An already pinned box is left alone: the PUT made cz-configd rewrite
        snmpd.conf and step 4 restart snmpd on every rerun for no change.
        """
        appliance = self._get_appliance(appliance_id)
        if self._engine_type_pinned(appliance):
            # print(f"DEBUG step3: appliance={appliance_id} engineIDType already pinned, no PUT")
            return False
        lines = self._snmpd_lines_without_engine_pins(appliance)
        lines.append(f"engineIDType {ENGINE_ID_TYPE}")
        self._put_snmpd_conf(appliance, "\n".join(lines), enabled=True)
        return True

    @staticmethod
    def _require_snmp_keys(cfg: SnmpConfig, keys: Dict[str, Tuple[str, str]]) -> None:
        """Last check before the PUT: every user name is a snmpd token and every localized key is hex.

        core.snmp_model already refused bad values at load; this guards the API
        against a caller that skipped it, because a newline or space in these
        fields would become another snmpd.conf directive.
        """
        for user in cfg.users:
            if not re.fullmatch(SNMP_NAME_RE, user.name or ""):
                raise AppliancePutError("Refusing SNMP user; it must match SNMP_NAME_RE")
        for name, pair in keys.items():
            for label, value in zip(("auth key", "priv key"), pair):
                if not value or not _HASH_RE.fullmatch(value):
                    raise AppliancePutError(f"Refusing SNMP {label} for {name}; expected hex")
        # print(f"DEBUG snmp put: users={len(cfg.users)} keys={len(keys)}")

    @staticmethod
    def _snmp_context(appliance: Dict[str, Any], context: Dict[str, str]) -> Dict[str, str]:
        """Placeholder values for the system templates: the caller's (hostname, collective) plus this appliance's name and site."""
        out = dict(context or {})
        out.setdefault("name", str(appliance.get("name") or ""))
        out.setdefault("site", str(appliance.get("siteName") or ""))
        return out

    def _build_conf(
        self, appliance: Dict[str, Any], cfg: SnmpConfig, keys: Dict[str, Tuple[str, str]],
        context: Dict[str, str], replace: bool,
    ) -> Tuple[List[str], List[str]]:
        """New snmpd.conf lines and removed lines for this appliance (core.snmp_model.build_snmpd_conf)."""
        existing = self._snmpd_conf(appliance)
        drop = self._engine_pin_patterns() + self._community_patterns()
        return build_snmpd_conf(
            existing, cfg, keys, self._snmp_context(appliance, context),
            replace=replace, engine_line=f"engineIDType {ENGINE_ID_TYPE}",
            drop_line=lambda line: self._line_dropped(line, drop),
        )

    def plan_snmp_config(
        self, cfg: SnmpConfig, context: Dict[str, str], *, appliance_id: str, replace: bool,
    ) -> List[str]:
        """Preview, read-only: the lines menu 1 would remove from this appliance's snmpd.conf (createUser keys hidden)."""
        appliance = self._get_appliance(appliance_id)
        _new, removed = self._build_conf(appliance, cfg, {}, context, replace)
        return [redact_line(line) for line in removed]

    def push_snmp_config(
        self,
        cfg: SnmpConfig,
        keys: Dict[str, Tuple[str, str]],
        context: Dict[str, str],
        *,
        appliance_id: str,
        replace: bool,
        snapshot_label: str = "",
    ) -> List[str]:
        """Step 6: PUT every user (createUser, view, access line), the system lines and the extra lines.

        Add keeps everything else on the box; Replace rewrites snmpd.conf to
        exactly this configuration plus engineIDType. A Replace with no users is
        refused: it would delete every SNMP user and break monitoring. Returns
        the removed lines with keys hidden, for the report.
        """
        if not cfg.users:
            raise AppliancePutError("Refusing SNMP change with no users (it would remove every SNMP user)")
        self._require_snmp_keys(cfg, keys)
        appliance = self._get_appliance(appliance_id)
        if replace:
            write_replaced_snapshot(
                "snmp",
                snapshot_label or str(appliance.get("name") or appliance_id),
                appliance,
                only=SNMP_PUT_ALLOWED,
            )
        new, removed = self._build_conf(appliance, cfg, keys, context, replace)
        self._put_snmpd_conf(appliance, "\n".join(new), enabled=True)
        return [redact_line(line) for line in removed]

    def strip_localized_keys(self, names: Sequence[str], appliance_id: Optional[str] = None) -> None:
        """createUser has been consumed by snmpd. Leaving the localized keys in the API copy keeps them on disk; one PUT drops every listed user's line."""
        for name in names:
            if not re.fullmatch(SNMP_NAME_RE, name or ""):
                raise AppliancePutError("Refusing SNMP user; it must match SNMP_NAME_RE")
        appliance = self._get_appliance(appliance_id)
        existing = self._snmpd_conf(appliance)
        # Whitespace or end of line after the name, not \b: "-" and "." end a word,
        # so \b let user SW also strip the line of SW-2 or SW.ro.
        pats = [re.compile(rf"^\s*createUser\s+{re.escape(n)}(?=\s|$)", re.I) for n in names]
        kept = [line for line in existing.splitlines() if not any(p.match(line) for p in pats)]
        self._put_snmpd_conf(appliance, "\n".join(kept), enabled=True)

    def _put_snmpd_conf(self, appliance: Dict[str, Any], new_conf: str, enabled: bool) -> None:
        """GET body + snmpd.conf only. Keep site/NICs/tcpPort exactly as retrieved."""
        original = copy.deepcopy(appliance)
        aid = str(appliance.get("id") or "")
        if aid:
            self.note_rollback(aid, original, SNMP_PUT_ALLOWED, "SNMP")
        existing = appliance.get("snmpServer")
        if not isinstance(existing, dict):
            existing = {}
        snmp = dict(existing)
        snmp["enabled"] = enabled
        snmp["snmpd.conf"] = new_conf
        appliance["snmpServer"] = snmp
        body = self._sanitize_appliance_for_put(appliance)
        self._assert_put_safe(
            original,
            body,
            allowed=SNMP_PUT_ALLOWED,
            what="SNMP config",
        )
        self._put_appliance_body(body, what="SNMP config")

