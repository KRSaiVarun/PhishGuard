# Installation

## Kali Linux / Ubuntu WSL2

Install the system prerequisites using the distribution package manager:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
```

From the project directory:

```bash
bash scripts/setup.sh
source .venv/bin/activate
python -m phishguard.cli --help
```

If virtual-environment creation reports that `ensurepip` is unavailable, install the distribution's matching `python3-venv` package, then rerun setup. The setup script does not use `sudo pip` or install system packages.

Optional network diagnostics use `dig`, `ip`, and `ss`; install `dnsutils` and `iproute2` if needed. Missing diagnostic utilities are reported rather than silently treated as a successful check.
