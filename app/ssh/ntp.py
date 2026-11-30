"""SSH after NTP PUT: restart cz-customization (no Admin API for that unit).

chronyc ntpdata is the CLI check; there is no REST equivalent.
"""
from typing import Sequence, Union

import shlex

from config import ACAS_SSH_TIMEOUT, NTP_CHRONY_CONF, NTP_CUSTOMIZATION_UNIT
from core.utils import is_valid_host

from .client import SSHSession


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
        """sudo chronyc: sources list plus ntpdata per configured hostname.

        The name is operator data on a root shell. It is not a constant.
        """
        # print(f"DEBUG ntpdata: n={len(servers or ())}")
        def _run(client) -> str:
            chunks = [
                self._run(client, "sudo -S chronyc -n sources", sudo=True, check=False)
            ]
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
            if names:
                for name in names:
                    chunks.append(
                        self._run(
                            client,
                            f"sudo -S chronyc ntpdata {shlex.quote(name)}",
                            sudo=True,
                            check=False,
                        )
                    )
            else:
                chunks.append(
                    self._run(client, "sudo -S chronyc ntpdata", sudo=True, check=False)
                )
            return "\n".join(chunks)

        return self._with_ssh_endpoints(host, _run, error="chronyc ntpdata failed")
