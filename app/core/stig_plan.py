"""Menu 7 reboot order: which boxes reboot together, in sdpctl's order. No network, no I/O.

Ported in shape from sdpctl's ``appliance upgrade complete`` plan
(pkg/appliance/upgrade.go NewUpgradePlan, calculateBatches, createBatches;
MIT, see THIRD_PARTY_NOTICES.md), which reboots every appliance of a
collective without taking a whole site or the Controller cluster down:

  1. the primary Controller (the one the toolkit is logged in to) alone;
  2. every other Controller, one at a time;
  3. everything else in batches: gateways grouped by site, at most
     max_unavailable of one site's gateways in a batch; LogForwarders and
     Connectors grouped by site the same way (so the two halves of an HA
     Connector pair, which sit in one site, never reboot together; sdpctl
     groups them by their shared virtual IP, which the inventory does not
     keep); telemetry aggregators one at a time; every other box spread over
     the batches to even them out.

Each collective is planned on its own. The caller reboots one batch, waits
until every box in it is back, then starts the next.
"""
from typing import Dict, List, Sequence

from core.inventory import Target


def _role(t: Target) -> str:
    """The function that decides a box's place in the order (a Controller first, whatever else it runs)."""
    funcs = [f.lower() for f in (t.functions or [])]
    for role in ("controller", "gateway", "logforwarder", "connector", "telemetryaggregator"):
        if role in funcs:
            return role
    return "other"


def _site_key(t: Target) -> str:
    """Group key for "same site": the site id, else its name, else one shared bucket."""
    return t.site_id or t.site_name or "(no site)"


def _chunks(group: List[Target], size: int) -> List[List[Target]]:
    """Split one site's boxes into slices of at most size (sdpctl divideByMaxUnavailable)."""
    return [group[i:i + size] for i in range(0, len(group), size)]


def plan_reboots(targets: Sequence[Target], primary_id: str = "", max_unavailable: int = 1) -> List[List[Target]]:
    """The reboot batches for one collective, in order. Every target appears exactly once.

    max_unavailable below 1 counts as 1, as in sdpctl. Names sort each group, so
    the same inventory always gives the same plan.
    """
    size = max(1, int(max_unavailable or 1))
    ordered = sorted(targets, key=lambda t: (t.hostname.lower(), t.appliance_id))
    batches: List[List[Target]] = []
    controllers = [t for t in ordered if _role(t) == "controller"]
    primary = [t for t in controllers if primary_id and t.appliance_id == primary_id]
    batches += [[t] for t in primary]
    batches += [[t] for t in controllers if t not in primary]

    by_site: Dict[str, Dict[str, List[Target]]] = {"gateway": {}, "logforwarder": {}, "connector": {}}
    telemetry: List[Target] = []
    other: List[Target] = []
    for t in ordered:
        role = _role(t)
        if role in by_site:
            by_site[role].setdefault(_site_key(t), []).append(t)
        elif role == "telemetryaggregator":
            telemetry.append(t)
        elif role != "controller":
            other.append(t)

    # Slices per site; slice i of every site goes into batch i, so no batch has
    # more than `size` gateways (or LogForwarders) from one site.
    rest: List[List[Target]] = []

    def _spread(slices_by_group: List[List[List[Target]]]) -> None:
        for slices in slices_by_group:
            for i, piece in enumerate(slices):
                while len(rest) <= i:
                    rest.append([])
                rest[i].extend(piece)

    for role in ("gateway", "logforwarder", "connector"):
        _spread([_chunks(group, size) for _site, group in sorted(by_site[role].items())])
    _spread([[[t] for t in telemetry]])
    if other and not rest:
        rest.append([])
    for t in other:
        # Into the smallest batch, to even them out (sdpctl SmallestGroupIndex).
        min(rest, key=len).append(t)
    batches += [b for b in rest if b]
    # print(f"DEBUG stig plan: {len(batches)} batches for {len(ordered)} boxes, size {size}")
    return batches

