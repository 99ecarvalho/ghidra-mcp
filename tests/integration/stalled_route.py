"""Break and slow the route between a client and the disposable Ghidra Server.

Only for the unshared network namespace of the shared-server integration tests (the runner refuses the
host namespace): the namespace owner may use iptables and tc there, and every rule disappears with it.

* drop():     every packet to or from the repository ports is discarded, existing connections included
              (a firewall whose grant expired: nothing is reset, nothing answers).
* restore():  the route returns. With ``connections_lost`` the connections that existed when the route
              dropped stay dead while new ones pass (a firewall that forgot its state): a client blocked on
              such a connection never hears from the server again, unlike a plain TCP stall that resumes.
* throttle(): a bandwidth limit on the repository ports in both directions; other loopback traffic
              (the test's own HTTP calls) is not affected.
"""

import re
import shutil
import subprocess


class StalledRoute:
    def __init__(self, first_port=18100, last_port=18102):
        self.ports = f"{first_port}:{last_port}"
        self.first_port = first_port
        self.last_port = last_port
        self.lost = []
        self.dropping = False
        self.throttled = False

    @staticmethod
    def available():
        return all(shutil.which(tool) for tool in ("iptables", "tc", "ss"))

    @staticmethod
    def _run(*command):
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20)
        if result.returncode:
            raise AssertionError(" ".join(command) + "\n" + result.stdout)
        return result.stdout

    def _blanket(self, action):
        for flag in ("--dports", "--sports"):
            self._run("iptables", action, "OUTPUT", "-p", "tcp", "-m", "multiport", flag, self.ports, "-j", "DROP")

    def _flow_rules(self, action, ports):
        for port in ports:
            for flag in ("--sport", "--dport"):
                self._run("iptables", action, "OUTPUT", "-p", "tcp", flag, str(port), "-m", "multiport",
                          "--dports" if flag == "--sport" else "--sports", self.ports, "-j", "DROP")

    def _client_ports(self):
        """Ephemeral ports of the connections that exist now towards the repository."""
        text = self._run("ss", "-tnH", "state", "established")
        found = set()
        for line in text.splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            local = re.search(r":(\d+)$", fields[-2])
            peer = re.search(r":(\d+)$", fields[-1])
            if local and peer and self.first_port <= int(peer.group(1)) <= self.last_port:
                found.add(int(local.group(1)))
        return found

    def drop(self):
        if self.dropping:
            return
        self.lost = sorted(self._client_ports())
        self._blanket("-I")
        self.dropping = True

    def restore(self, connections_lost=False):
        """The route returns; optionally the connections that existed at drop() stay dead."""
        if self.dropping:
            self._blanket("-D")
            self.dropping = False
        if connections_lost and self.lost:
            self._flow_rules("-I", self.lost)
        else:
            self.forget_lost_connections()

    def forget_lost_connections(self):
        if self.lost:
            try:
                self._flow_rules("-D", self.lost)
            except AssertionError:
                pass  # the rules were never installed
        self.lost = []

    def wan_like(self):
        """An Ethernet MTU and a short queue on lo, before the connections under test are made.

        With the loopback MTU of 64 KiB one segment is 64 KiB, the kernel autotunes a multi-megabyte
        send buffer and queues megabytes in the shaper, so one blocked write lasts for seconds on a
        link that moves data all the time: nothing like a wide-area link.
        """
        self._run("ip", "link", "set", "dev", "lo", "mtu", "1500")

    def throttle(self, kilobytes_per_second):
        self.unthrottle()
        rate = f"{int(kilobytes_per_second) * 8}kbit"
        self._run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "htb", "default", "10")
        self._run("tc", "class", "add", "dev", "lo", "parent", "1:", "classid", "1:10", "htb", "rate", "10gbit")
        self._run("tc", "class", "add", "dev", "lo", "parent", "1:", "classid", "1:20", "htb",
                  "rate", rate, "ceil", rate, "burst", "128k", "cburst", "128k")
        self._run("tc", "qdisc", "add", "dev", "lo", "parent", "1:20", "handle", "20:", "pfifo", "limit", "100")
        mask = "0xfffc"  # 18100..18103
        for selector in ("dport", "sport"):
            self._run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1",
                      "u32", "match", "ip", selector, str(self.first_port), mask, "flowid", "1:20")
        self.throttled = True

    def unthrottle(self):
        if self.throttled:
            subprocess.run(("tc", "qdisc", "del", "dev", "lo", "root"), stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=20)
            self.throttled = False

    def reset(self):
        self.restore()
        self.unthrottle()
