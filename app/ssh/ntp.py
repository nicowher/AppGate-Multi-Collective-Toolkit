"""SSH after NTP PUT: restart cz-customization (no Admin API for that unit).

chronyc ntpdata is the CLI check; there is no REST equivalent.
"""
from typing import List, Sequence, Union

import re
import shlex

from config import ACAS_SSH_TIMEOUT, NTP_CHRONY_CONF, NTP_CUSTOMIZATION_UNIT
from core.checks import is_ip, is_valid_host

from .client import SSHSession


# One data row of "chronyc sources": mode (^ server, = peer, # refclock),
# state, then the name or address column. Header and rule lines do not match.
_SOURCE_ROW = re.compile(r"^([\^=#])(\S)\s+(\S+)")


def _source_names(sources_out: str) -> List[str]:
    """The name/address column of each "chronyc sources" data row, in order."""
    return [m.group(3) for m in (_SOURCE_ROW.match(ln) for ln in (sources_out or "").splitlines()) if m]


def _name_matches(row_name: str, host: str) -> bool:
    """True when a "chronyc -N sources" name is host. chronyc cuts a long name to
    its column width, so a cut name (ending in its marker) matches by prefix."""
    row = (row_name or "").strip().lower()
    want = (host or "").strip().lower()
    if not row or not want:
        return False
    if row == want:
        return True
    cut = row.rstrip(">")
    return cut != row and len(cut) >= 8 and want.startswith(cut)


def source_addresses(named_out: str, numeric_out: str, host: str) -> List[str]:
    """The addresses chrony uses for host, read from "chronyc -N sources" and "chronyc -n sources".

    chronyc ntpdata takes an address, and chrony shows a server given by name
    only by the address it resolved, so "chronyc ntpdata <name>" did a new DNS
    lookup that could land on a different address of a round-robin name and
    print nothing. Both listings come from the same source table in the same
    order, so row i of the -N list (original names) is row i of the -n list
    (addresses). A pool name can give several rows. Empty when the counts
    differ (the table changed between the two calls) or nothing matches.
    """
    names = _source_names(named_out)
    addrs = _source_names(numeric_out)
    if len(names) != len(addrs):
        return []
    out: List[str] = []
    for name, addr in zip(names, addrs):
        if _name_matches(name, host) and is_ip(addr) and addr not in out:
            out.append(addr)
    return out


class NtpSsh(SSHSession):
    """SSH for menu 5. There is no Admin API for these steps."""
    def restart_customization(self, host: Union[str, Sequence[str]]) -> str:
        """cz-customization applies the NTP PUT to chrony. It has no API trigger, so it is restarted over SSH."""
        # print(f"DEBUG ntp-ssh: restart {NTP_CUSTOMIZATION_UNIT} hosts={host!r}")
        def _run(client) -> str:
            return self._run(
                client,
                f"sudo -S systemctl restart {shlex.quote(NTP_CUSTOMIZATION_UNIT)}",
                sudo=True,
                timeout=ACAS_SSH_TIMEOUT,
            )

        return self._with_ssh_endpoints(
            host, _run, error="cz-customization restart failed"
        )

    def pull_configuration(self, host: Union[str, Sequence[str]]) -> str:
        """Make the box fetch its configuration from the Controller now (cz-config pull-configuration).

        The NTP PUT goes to the Controller, which hands it to the box later.
        Restarting cz-customization before the box has it runs the appliance
        customization without the key, so the keyed NTP line is never added.
        Pulling first puts the key on the box before the restart.
        """
        # print(f"DEBUG ntp-ssh: pull-configuration hosts={host!r}")
        def _run(client) -> str:
            return self._run(client, "sudo -S cz-config pull-configuration", sudo=True, check=False)

        return self._with_ssh_endpoints(host, _run, error="cz-config pull-configuration failed")

    def chrony_server_lines(self, host: Union[str, Sequence[str]]) -> str:
        """The server and pool lines of chrony's config. They carry a key number, never the key itself (that is in the keyfile)."""
        # print(f"DEBUG ntp-ssh: server lines from {NTP_CHRONY_CONF}")
        def _run(client) -> str:
            return self._run(
                client,
                f"sudo -S grep -E '^[[:space:]]*(server|pool)[[:space:]]' {shlex.quote(NTP_CHRONY_CONF)}",
                sudo=True,
                check=False,
            )

        return self._with_ssh_endpoints(host, _run, error="reading chrony config failed")

    def burst(self, host: Union[str, Sequence[str]]) -> str:
        """Ask chrony to send a few requests to every source now (chronyc burst 4/4).

        chrony backs off to a long poll interval (Poll 9 is 512 s) when a server
        does not answer, so without this it may not send one request inside
        the verify window and a reachable server would still fail. Runs on the
        pooled session (no new login). The output is not checked: the verify
        that follows is the real test.
        """
        # print(f"DEBUG ntp-ssh: burst hosts={host!r}")
        def _run(client) -> str:
            return self._run(client, "sudo -S chronyc burst 4/4", sudo=True, check=False)

        return self._with_ssh_endpoints(host, _run, error="chronyc burst failed")

    def ntpdata(
        self,
        host: Union[str, Sequence[str]],
        servers: Sequence = (),
    ) -> str:
        """sudo chronyc: the sources list (names and addresses) plus ntpdata per configured server.

        An IP server is queried by its address. A server given by name is
        queried by the address(es) chrony resolved it to (see
        source_addresses); the name itself is only a last resort, because
        chronyc ntpdata does not know a source by name. The name is operator
        data on a root shell, so it is checked and quoted. It is not a constant.
        """
        # print(f"DEBUG ntpdata: n={len(servers or ())}")
        def _run(client) -> str:
            numeric = self._run(client, "sudo -S chronyc -n sources", sudo=True, check=False)
            chunks = [numeric]
            names = []
            for entry in servers or ():
                if isinstance(entry, dict):
                    name = str(entry.get("hostname") or "").strip()
                else:
                    name = str(entry or "").strip()
                if name and name not in names:
                    if not is_valid_host(name):
                        raise ValueError(f"NTP hostname is not an IP or FQDN: {name!r}")
                    names.append(name)
            if not names:
                chunks.append(self._run(client, "sudo -S chronyc ntpdata", sudo=True, check=False))
                return "\n".join(chunks)
            named = ""
            if any(not is_ip(n) for n in names):
                # The -N list carries the configured names, so the verify's
                # "server named in the output" check also holds for a name.
                named = self._run(client, "sudo -S chronyc -N sources", sudo=True, check=False)
                chunks.append(named)
            queried = []
            for name in names:
                addrs = [name] if is_ip(name) else source_addresses(named, numeric, name)
                # if DEBUG: print(f"DEBUG ntpdata: {name!r} -> {addrs!r}")
                for addr in addrs or [name]:
                    if addr in queried:
                        continue
                    queried.append(addr)
                    chunks.append(
                        self._run(client, f"sudo -S chronyc ntpdata {shlex.quote(addr)}", sudo=True, check=False)
                    )
            return "\n".join(chunks)

        return self._with_ssh_endpoints(host, _run, error="chronyc ntpdata failed")
