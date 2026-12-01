"""Shared AppGate admin API.

``AppGateClient`` is HTTP login + GET/PUT. The appliance list, SNMP, NTP and
allowSources are mixins (``api/inventory.py``, ``api/snmp.py``, ``api/ntp.py``,
``api/allow_sources.py``). The Controller TLS session (CNSA) is ``api/tls.py``.
Inventory shape (Target, health) is ``core/inventory.py``. Shared login/exclude is ``core/run.py``. One client per
collective (own bearer token).
"""
from .appgate import AppGateClient, AppliancePutError

__all__ = ["AppGateClient", "AppliancePutError"]
