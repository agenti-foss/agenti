# Installing Agenti

```
curl -fsSL https://apt.agenti-foss.org/install.sh | sudo sh
```

It ends with the address to open and a one-time **setup code**. The full guide, with the same steps by
hand, first-run setup, updating, removing and troubleshooting, is
[docs/help/installing.md](help/installing.md) (also `agenti docs installing`). This page adds
what someone reading the source wants to know.

## What it installs

The installer adds Agenti's signed apt repository, `https://apt.agenti-foss.org`, trusting it only
with the release key whose fingerprint is `2D6F 55F9 385B 8C76 0C2E 95BD 8111 66F5 1B2D AE49`. The key
is in `packaging/apt/agenti-release-key.asc`; how it is kept is in
[release-signing.md](release-signing.md).

| Package | What it is |
|---|---|
| `agenti-runtime` | Agenti's own Python and its libraries, bundled and pinned. Installing fetches Anthropic's Claude Code from PyPI, checked against its pinned SHA-256. |
| `agenti` | The command line, the agents and the web interface. |

The agents' tools (nmap, tshark, suricata and others) are *recommended* packages: one your distribution
does not have, such as netexec outside Kali, is skipped without stopping the install.

## Where things are

| Path | What |
|---|---|
| `/usr/bin/agenti` | the CLI (`agenti --help`, `agenti docs`) |
| `/usr/lib/agenti` | the code (read-only, owned by the package) |
| `/usr/lib/agenti-runtime` | the bundled Python |
| `/var/lib/agenti` | the user database, sign-in sessions, the TLS certificate |
| `/var/lib/agenti/data` | the data (the vault's mount point when it is on) |
| `/etc/agenti/api.conf` | how the web interface is reached (`sudo agenti gui configure --help`) |

What apt does at each step, and how the packages are built: [packaging.md](packaging.md).
