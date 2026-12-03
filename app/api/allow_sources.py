"""allowSources PUT helpers (mixin on AppGateClient)."""
from __future__ import annotations

import copy
from typing import Any, Dict, List, Sequence

from config import ALLOW_SOURCES_PUT_ALLOWED, ALLOW_SOURCES_SLOT_PARENT
from core.utils import debug_log
from core.checks import allow_source_key
from core.reports import write_replaced_snapshot

from .errors import AppliancePutError

ALLOW_SOURCES_PARENTS = tuple(sorted(set(ALLOW_SOURCES_SLOT_PARENT.values())))


class AllowSourcesMixin:
    """Menu 6 reads and PUTs of allowSources. Mixed into AppGateClient so it reuses that client's token, CA pin and If-Match handling."""
    @staticmethod
    def _allow_source_key(entry: Any) -> tuple:
        """The shared key (core.checks.allow_source_key), so the PUT and the preview cannot disagree."""
        return allow_source_key(entry)

    @staticmethod
    def _allow_source_body(entry: Any) -> Dict[str, Any]:
        """GUI blank NIC = Any: omit nic. Empty string 422s (must not be empty)."""
        key = AllowSourcesMixin._allow_source_key(entry)
        # A refused row comes back as ("", -1, ""); prefix 0 is valid for 0.0.0.0 and ::.
        if not key[0] or key[1] < 0:
            raise AppliancePutError("allowSources address or netmask is invalid")
        out: Dict[str, Any] = {"address": key[0], "netmask": key[1]}
        if key[2]:
            out["nic"] = key[2]
        return out

    def peek_allow_slots(self, appliance_id: str) -> Dict[str, Dict[str, Any]]:
        """Each parent's allowSources as it is now: {parent: {"keys": set of (address, prefix, nic), "empty": bool, "rows": int}}.

        Per slot, not merged: a row in the SSH slot says nothing about the
        Admin slot, and an empty slot means any address may connect, so Add
        onto it takes access away. A parent with no allowSources array is
        left out (menu 6 never creates one). "empty" is judged on the raw
        list, so a slot holding only rows this toolkit cannot parse is not
        mistaken for an open one.
        """
        appliance = self._get_appliance(appliance_id)
        out: Dict[str, Dict[str, Any]] = {}
        for parent in ALLOW_SOURCES_PARENTS:
            block = appliance.get(parent)
            if not isinstance(block, dict) or "allowSources" not in block:
                continue
            rows = block.get("allowSources")
            rows = rows if isinstance(rows, list) else []
            keys = {self._allow_source_key(item) for item in rows}
            keys.discard(("", -1, ""))
            # "rows" is the raw count: a Replace that keeps the same keys still
            # changes a slot that holds a duplicate or an unparsable row.
            out[parent] = {"keys": keys, "empty": not rows, "rows": len(rows)}
        # print(f"DEBUG allow: slots={ {p: (len(v['keys']), v['empty']) for p, v in out.items()} }")
        return out

    def update_allow_sources(
        self,
        appliance_id: str,
        desired_by_parent: Dict[str, List[Dict[str, Any]]],
        *,
        overwrite: bool,
        snapshot_label: str = "",
        narrowing_ok: Sequence[str] = (),
    ) -> Dict[str, int]:
        """PUT each slot onto its parent.allowSources only if that array already exists.

        narrowing_ok: the parents the operator confirmed as open-to-any today
        (empty list) and about to be limited. In Add mode a parent that is
        empty on this fresh GET but not in that list is refused: the slot
        changed after the preview, so the confirm did not cover taking its
        access away. Replace has its own lockout check and two-step confirm.
        """
        appliance = self._get_appliance(appliance_id)
        original = copy.deepcopy(appliance)
        self.note_rollback(appliance_id, original, ALLOW_SOURCES_PUT_ALLOWED, "allowSources")
        nonempty = {p: rows for p, rows in desired_by_parent.items() if rows}
        if overwrite and not nonempty:
            raise AppliancePutError(
                "Refusing replace with empty allowSources (admin lockout)"
            )
        if overwrite:
            write_replaced_snapshot(
                "allow-sources",
                snapshot_label or str(appliance.get("name") or appliance_id),
                original,
                only=ALLOW_SOURCES_PUT_ALLOWED,
            )
        debug_log(f"allowSources: overwrite={overwrite} parents={list(nonempty)}")
        wrote = False
        counts: Dict[str, int] = {}
        for parent, desired in nonempty.items():
            block = appliance.get(parent)
            if not isinstance(block, dict) or "allowSources" not in block:
                continue
            rows = block.get("allowSources")
            if not isinstance(rows, list):
                rows = []
            built = [self._allow_source_body(x) for x in desired]
            if overwrite and not built:
                raise AppliancePutError(
                    "Refusing replace that would empty allowSources (admin lockout)"
                )
            if overwrite:
                new_rows = built
            else:
                if not rows and parent not in narrowing_ok:
                    # print(f"DEBUG allow: {parent} empty at PUT, not confirmed as narrowing")
                    raise AppliancePutError(
                        f"allowSources on {parent} is open to any address now but was not when previewed; "
                        "nothing was changed on this appliance. Run menu 6 again to review it"
                    )
                if any(not isinstance(x, dict) for x in rows):
                    # Keeping only the object rows deleted the others from the box
                    # on an Add, with nothing said. Refuse instead.
                    raise AppliancePutError(
                        f"allowSources on {parent} holds a row that is not an object; nothing was changed "
                        "on this appliance. Fix that row in the Admin UI, then run menu 6 again"
                    )
                seen = {self._allow_source_key(x) for x in rows}
                new_rows = list(rows)
                for body in built:
                    key = self._allow_source_key(body)
                    if key[0] and key not in seen:
                        seen.add(key)
                        new_rows.append(body)
            block["allowSources"] = new_rows
            appliance[parent] = block
            counts[parent] = len(new_rows)
            wrote = True
        if not wrote:
            raise AppliancePutError(
                "No matching allowSources arrays on this appliance GET"
            )
        body = self._sanitize_appliance_for_put(appliance)
        self._assert_put_safe(
            original,
            body,
            allowed=ALLOW_SOURCES_PUT_ALLOWED,
            what="allowSources",
        )
        self._put_appliance_body(body, what="allowSources")
        return counts
