"""Appliance inventory for every menu: GET /appliances and /appliances/status, health, and the Target rows.

Split out of api/appgate.py as a mixin (like api/snmp.py, api/ntp.py and
api/allow_sources.py), so the client class keeps login, rights, paging and the
PUT safety rules, and the list-to-Target rules live here.
"""
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import requests

from config import (
    API_TIMEOUT,
    APPLIANCE_SKIP_STATUS,
    APPLIANCE_STATUS_PATH,
    DEBUG,
    DEBUG_BODY_PREVIEW,
    STATUS_RIGHT_MIN_PEER,
)
from core.checks import is_ip, is_valid_host
from core.inventory import (
    Target,
    appliance_admin_ip,
    appliance_functions,
    appliance_health,
    appliance_hosts,
    appliance_ssh_host,
    is_selectable,
    status_self_ips,
)
from core.reports import redact_preview

from .common import _range_total, _strip_controls, _strip_display
from .tls import _http


# Controllers (agip, lowercased) whose no-range status retry returned no live
# status this session; the retry is skipped for them on later menu runs.
_STATUS_RETRY_USELESS: set = set()


def _status_lacks_details(items: Any) -> bool:
    """True when a status reply has rows but none carries a details object.

    A v25 Controller has returned status "n/a" with no stats for every box. That
    reply has no health, so one documented retry (no range parameter) is worth
    one call, and the operator is told if it stays that way. An empty list is not
    "lacking": there is nothing to improve.
    """
    rows = [i for i in (items or []) if isinstance(i, dict)]
    return bool(rows) and not any(isinstance(i.get("details"), dict) for i in rows)


def _merge_self_ips(nic_ips: List[str], status: Dict[str, Any]) -> List[str]:
    """Status addresses are not always on the NIC list. Exclude-self misses them if they are dropped."""
    out: List[str] = []
    for ip in list(nic_ips) + status_self_ips(status):
        text = str(ip or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def status_state(item: Dict[str, Any]) -> Tuple[str, str]:
    """(state, health) from one GET /appliances/status row, lower-case; "" for a missing or non-text field."""
    state = item.get("state") if isinstance(item.get("state"), str) else ""
    health = item.get("status") if isinstance(item.get("status"), str) else ""
    return state.strip().lower(), health.strip().lower()


class InventoryMixin:
    """Appliance list and health. Mixed into AppGateClient so it reuses that client's token, paging and CA pin."""

    def appliance_state(self, appliance_id: str) -> Tuple[str, str]:
        """(state, health) of one appliance from GET /appliances/status, ("", "") when it is not listed.

        Menu 7 waits on these after a reboot, as sdpctl does: ready means state
        controller_ready or appliance_ready, and a Controller must not be busy.
        """
        return status_state(self.get_appliance_status().get(str(appliance_id)) or {})

    def set_maintenance(self, appliance_id: str, enabled: bool) -> str:
        """Turn a Controller's maintenance mode on or off (POST /appliances/{id}/maintenance). Returns the change id.

        sdpctl puts each Controller in maintenance mode before rebooting it and
        takes it out after. The Controller answers with a change id; wait_change
        waits for that change to finish.
        """
        response = _http().post(
            f"{self.base_url}/appliances/{appliance_id}/maintenance",
            headers=self.headers,
            json={"enabled": bool(enabled)},
            verify=self._verify(),
            timeout=API_TIMEOUT,
            allow_redirects=False,
        )
        if response.status_code not in (200, 202):
            body = _strip_controls(redact_preview(response.text or "", DEBUG_BODY_PREVIEW))
            raise RuntimeError(f"maintenance mode {'on' if enabled else 'off'} refused (HTTP {response.status_code}): {body}")
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        change = str(payload.get("id") or "") if isinstance(payload, dict) else ""
        # print(f"DEBUG maintenance: {appliance_id} enabled={enabled} change={change!r}")
        if not change:
            # Without the id there is no way to know when the change is done, and
            # a reboot must not start while maintenance mode may not be in effect.
            raise RuntimeError(f"maintenance mode {'on' if enabled else 'off'}: the Controller returned no change id")
        return change

    def wait_change(self, appliance_id: str, change_id: str, timeout: int, poll: int = 3) -> None:
        """Wait for an appliance change to finish (GET /appliances/{id}/change/{changeId}), as sdpctl RetryUntilCompleted.

        Done when status is completed and result success. A result of failure
        stops at once; running past timeout seconds raises. An empty id is an
        error, not "done": treating it as done let a reboot start while the
        maintenance change could still be running.
        """
        if not change_id:
            raise RuntimeError("no change id to wait for")
        deadline = time.monotonic() + max(1, int(timeout))
        while True:
            response = _http().get(
                f"{self.base_url}/appliances/{appliance_id}/change/{change_id}",
                headers=self.headers,
                verify=self._verify(),
                timeout=API_TIMEOUT,
                allow_redirects=False,
            )
            payload: Any = {}
            if response.status_code == 200:
                try:
                    payload = response.json()
                except ValueError:
                    payload = {}
            payload = payload if isinstance(payload, dict) else {}
            status = str(payload.get("status") or "").lower()
            result = str(payload.get("result") or "").lower()
            if result == "failure":
                details = _strip_controls(str(payload.get("details") or ""))[:200]
                raise RuntimeError(f"appliance change failed: {details or 'no details'}")
            if status == "completed" and result == "success":
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"appliance change not completed after {timeout} s (status {status or 'unknown'})")
            time.sleep(max(1, int(poll)))

    def get_appliances(self) -> list:
        """Every appliance this token can view. Paginate if JSON range says so."""
        response = _http().get(
            f"{self.base_url}/appliances",
            headers=self.headers,
            verify=self._verify(),
            timeout=API_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
        try:
            payload = response.json()
        except ValueError:
            raise RuntimeError("GET /appliances returned non-JSON")
        if isinstance(payload, list):
            return payload
        chunk = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(chunk, list):
            # Same rule as _paged_get: a reply with no list is an error, not an
            # empty collective (it used to read as "0 appliances" with no reason).
            raise RuntimeError(
                f"GET /appliances returned an unexpected reply (a JSON {type(payload).__name__} "
                "with no list of appliances); check the Controller version and the API user's View rights"
            )
        total = _range_total(payload.get("range"))
        if total is not None and total > len(chunk):
            # print(f"DEBUG appliances: first page n={len(chunk)} total={total}")
            return self._paged_get("/appliances", start=len(chunk), seed=chunk)
        return chunk

    def get_appliance_status(self) -> Dict[str, Dict[str, Any]]:
        """6.3+ replacement for GET /stats/appliances → GET /appliances/status."""
        # A failed status read must not look like n/a and stay selectable.
        # print(f"DEBUG step2: GET {APPLIANCE_STATUS_PATH} host={self.agip}")
        if DEBUG:
            print(f"      DEBUG step2: GET {APPLIANCE_STATUS_PATH} on {self.agip}", file=sys.stderr)
        # AppGate's spec allows only the vendor Accept here (application/json is for
        # /admin/version only, and these Controllers refuse it), so no other
        # Accept is tried.
        items = self._paged_get(APPLIANCE_STATUS_PATH)
        retried = False
        ctrl = (self.agip or "").lower()
        if _status_lacks_details(items) and ctrl not in _STATUS_RETRY_USELESS:
            # A v25 Controller has answered with status "n/a" and no live stats
            # (no cpu, no details) for every box. The spec says a plain GET makes
            # the Controller query each active appliance, so ask once more with
            # no range parameter, exactly as documented. If that is no better,
            # the first reply is kept and the operator is told below.
            # print(f"DEBUG step2: status rows lack details; one retry with no range on {self.agip}")
            retried = True
            try:
                retry = self._paged_get(APPLIANCE_STATUS_PATH, ranged=False)
            except (requests.exceptions.RequestException, RuntimeError) as exc:
                retry = None
                if DEBUG:
                    resp = getattr(exc, "response", None)
                    code = getattr(resp, "status_code", "-")
                    body = _strip_controls(redact_preview(getattr(resp, "text", "") or "", DEBUG_BODY_PREVIEW))
                    print(f"      DEBUG step2: status retry failed: {type(exc).__name__} HTTP {code} body={body!r}", file=sys.stderr)
            if retry and not _status_lacks_details(retry):
                items = retry
            else:
                # The status call queries every appliance and can be slow, so a
                # retry that gave nothing better is not repeated this session.
                _STATUS_RETRY_USELESS.add(ctrl)
        if DEBUG:
            # Field names and status words only, never other values.
            rows = [i for i in items if isinstance(i, dict)]
            first = rows[0] if rows else {}
            details = first.get("details") if isinstance(first.get("details"), dict) else {}
            print(
                f"      DEBUG step2: peer v{self.api_version} status items={len(items)} retried={retried} "
                f"has cpu={'cpu' in first} has details={bool(details)} "
                f"status values={sorted({str(r.get('status')) for r in rows})[:6]} "
                f"details keys={sorted(details)[:20]}",
                file=sys.stderr,
            )
        if _status_lacks_details(items):
            # Not a toolkit failure: the Controller itself returned no live status.
            # Say so once, because the health column and APPLIANCE_SKIP_STATUS
            # depend on it and an operator would otherwise trust the blank column.
            # On 7.0 (v25) the usual cause is the API user's role lacking Check
            # Status on Appliance: the Controller then answers "n/a" for every box
            # instead of refusing. When the login reply shows that right is
            # missing, name it; otherwise keep the general hint.
            privs = getattr(self, "login_privileges", None)
            lacks_status_right = (
                self._peer_major() >= STATUS_RIGHT_MIN_PEER
                and privs is not None
                and self._privilege_entry(privs, "Check Status Appliance", ("checkstatus",))["ok"] is False
            )
            # print(f"DEBUG step2: n/a status; lacks Check Status right={lacks_status_right}")
            if lacks_status_right:
                hint = (f"The API user's admin role on this v{self.api_version} Controller has no Check Status "
                        "on Appliance; add it to get health, CPU and roles.")
            else:
                hint = "Check the appliance status in this Controller's Admin UI."
            print(
                f"      Note: {self.agip} returned no live status for its appliances (status n/a, no stats). "
                "Health shows a dash and offline boxes cannot be skipped for this collective. " + hint,
                file=sys.stderr,
            )
        out: Dict[str, Dict[str, Any]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            # API may key by id, applianceId, or nest under appliance.
            aid = (
                item.get("id")
                or item.get("applianceId")
                or item.get("appliance_id")
            )
            if not aid and isinstance(item.get("appliance"), dict):
                aid = item["appliance"].get("id")
            if aid:
                out[str(aid)] = item
        return out

    def list_targets(
        self,
        collective: int = 1,
        fallback_ip: str = "",
        collective_fqdn: str = "",
        skipped_out: Optional[List[Target]] = None,
        skip_status: Optional[tuple] = None,
    ) -> List[Target]:
        """Activated appliances this token can view, tagged with *collective* index.

        A box the health check sets aside (APPLIANCE_SKIP_STATUS) goes to
        skipped_out with its skip_reason, when the caller passes that list; it
        was simply dropped before, so a Controller at "warning" vanished from
        every table and menu 4 could not tell its collective was incomplete.
        skip_status: the health values to set aside; None means
        APPLIANCE_SKIP_STATUS (read-only tools pass APPLIANCE_SKIP_STATUS_READONLY).
        """
        raw = self.get_appliances()
        status_by_id = self.get_appliance_status()
        print(
            f"      [{collective}] {self.fqdn or self.agip}: {len(raw)} appliance(s)",
            file=sys.stderr,
        )
        targets: List[Target] = []
        for appliance in raw:
            if not isinstance(appliance, dict):
                print("      skip one appliance: the Controller returned a non-object entry", file=sys.stderr)
                continue
            try:
                target = self._appliance_target(
                    appliance, status_by_id, collective, collective_fqdn, fallback_ip, skip_status
                )
            except (AttributeError, TypeError, ValueError, KeyError) as exc:
                # One odd appliance must not drop every box of this Controller.
                label = _strip_controls(str(appliance.get("name") or appliance.get("id") or "?"))
                # print(f"DEBUG list_targets: skip {label!r} {type(exc).__name__}: {exc}")
                print(
                    f"      skip {label}: unexpected appliance data from the Controller ({type(exc).__name__})",
                    file=sys.stderr,
                )
                continue
            if target is None:
                continue
            if target.skip_reason:
                if skipped_out is not None:
                    skipped_out.append(target)
                else:
                    print(f"      skip {target.hostname}: {target.skip_reason}", file=sys.stderr)
                continue
            targets.append(target)
        if DEBUG:
            # Per-collective summary for comparing a v24 and a v25 Controller in one run.
            print(
                f"      DEBUG collective {collective}: peer v{self.api_version} login id={self._login_id_field} "
                f"appliances={len(raw)} selectable={len(targets)} "
                f"health={sorted({t.health for t in targets})}",
                file=sys.stderr,
            )
        return targets

    def _appliance_target(
        self,
        appliance: Dict[str, Any],
        status_by_id: Dict[str, Dict[str, Any]],
        collective: int,
        collective_fqdn: str,
        fallback_ip: str,
        skip_status: Optional[tuple] = None,
    ) -> Optional[Target]:
        """One appliance row to a Target, or None when it is skipped (not activated, unhealthy, no address).

        A field of an unexpected type raises, and list_targets skips only this box.
        """
        # The name is printed in the table, every result line and the reports, so
        # control and bidi characters from the Controller are removed here once.
        name = _strip_display(str(appliance.get("name") or appliance.get("id") or "?")) or "?"
        # Text, like the status map's keys: a numeric id used to miss its health row.
        aid = str(appliance.get("id") or "")
        if not aid:
            return None
        if appliance.get("activated") is False:
            print(
                f"      skip {name}: not activated",
                file=sys.stderr,
            )
            return None
        health = appliance_health(appliance, status_by_id.get(aid, {}))
        if DEBUG:
            item = status_by_id.get(aid, {})
            det = item.get("details") if isinstance(item.get("details"), dict) else {}
            where = [f"{k}" for k in ("status", "state") if isinstance(item.get(k), str) and item.get(k)]
            where += [f"details.{k}" for k in ("status", "state") if isinstance(det.get(k), str) and det.get(k)]
            # Which fields carried a health string for this box (the value is the health shown).
            print(
                f"      DEBUG health v{self.api_version} {name}: {health!r} from fields {where or ['none']}"
                f"{'' if item else ' (no status item for this id)'}",
                file=sys.stderr,
            )
        # An unhealthy box is built in full and marked, not dropped: the caller
        # shows it as skipped and may include it after a confirm.
        skip_list = APPLIANCE_SKIP_STATUS if skip_status is None else skip_status
        skip_reason = "" if is_selectable(health, skip_list) else f"not healthy ({health})"
        ssh_fqdn, ssh_ips = appliance_hosts(appliance)
        # Admin hostname first, then admin IP. The other NIC IPs stay in ssh_ips as fallbacks.
        ssh_host = appliance_ssh_host(appliance)
        admin_ip = appliance_admin_ip(appliance)
        ssh_ip = admin_ip or (ssh_host if is_ip(ssh_host) else (ssh_ips[0] if ssh_ips else ""))
        if ssh_host and not is_ip(ssh_host):
            ssh_fqdn = ssh_host
        # An admin hostname that is not a valid FQDN (a control character, a
        # bidi mark) is dropped and the admin IP is used: it was printed raw in
        # the address column and on the host-key line, and SSH could not resolve it.
        if ssh_fqdn and not is_valid_host(ssh_fqdn):
            # print("DEBUG list_targets: dropped an admin hostname that is not a valid FQDN")
            ssh_fqdn = ""
        # print(f"DEBUG list_targets: {name} admin={ssh_fqdn!r} admin_ip={admin_ip!r} ips={ssh_ips!r}")
        if not ssh_fqdn and not ssh_ip:
            print(f"      skip {name}: no FQDN or IP for SSH", file=sys.stderr)
            return None
        return Target(
            appliance_id=aid,
            hostname=name,
            ssh_fqdn=ssh_fqdn,
            ssh_ip=ssh_ip,
            ssh_ips=ssh_ips,
            collective=collective,
            collective_fqdn=collective_fqdn or self.fqdn,
            collective_ip=fallback_ip or self.fallback_ip,
            functions=appliance_functions(appliance),
            health=health,
            self_ips=_merge_self_ips(ssh_ips, status_by_id.get(aid, {})),
            skip_reason=skip_reason,
            updated=str(appliance.get("updated") or "") if isinstance(appliance.get("updated"), str) else "",
            # Text only: a site object or list from an odd Controller reply is ignored, not shown.
            site_id=appliance.get("site") if isinstance(appliance.get("site"), str) else "",
            site_name=_strip_display(appliance.get("siteName")) if isinstance(appliance.get("siteName"), str) else "",
        )

