# Zoneinfo 3.0 — Lunar Temporal Observatory

Read-only Linux timezone and clock diagnostics for local systems and SSH fleets. Python 3.10+ standard library; Linux Bash and coreutils on inspected hosts. Chrony and systemd telemetry are optional. GPLv3.

## Requirements

- Python 3.10 or later.
- Linux with Bash and coreutils.
- OpenSSH client and authorized SSH access for remote inspection.
- Optional Chrony and systemd services for synchronization telemetry.

## Usage

```sh
python3 main.py
python3 main.py --show-sources --show-samples
python3 main.py localhost server-a.example.com server-b.example.com --ssh-user user
python3 main.py --hosts-file hosts.txt --workers 4 --samples 3
python3 main.py --json-file baseline.json
python3 main.py --baseline baseline.json --csv-file report.csv --prometheus-file zoneinfo.prom
python3 main.py --strict --fail-on-warning
python3 -m unittest -v
```

For remote examples, replace the example hostnames and username with authorized connection details. Keep real host inventories and generated telemetry out of public repositories.

## Presentation

Moon truecolor palette on interactive terminals. Use `--color always` to force colors, `--color never` to disable them, and `--ascii` for ASCII deviation bars. A monospace terminal font such as JetBrains Mono or DejaVu Sans Mono at 11–12 pt is recommended. The application does not install or change fonts. Other Unicode symbols may remain in ASCII-bar mode.

## Measurement and integrity

Clock offset is remote epoch minus the local wall-clock midpoint. Monotonic elapsed time supplies the approximate uncertainty interval. Failed samples and detectable local clock steps are rejected. The minimum-duration valid sample is selected. SSH process startup is included; this is not NTP network RTT or proof of synchronization. Chrony system time is signed positive for fast and negative for slow.

TZif parsing reports explicit upcoming transitions and the stored POSIX future rule; it does not extrapolate that rule. SHA-256 compares localtime bytes against the configured zone file when available. Clocksource, RTC and virtualization fields are optional. Unknown telemetry is not a healthy state.

Strict mode returns 2 for unreachable hosts, 3 for critical findings or unknown synchronization/clock estimates, and 0 otherwise. `--fail-on-warning` adds other warnings to strict failures. Export or input errors return 1. JSON, CSV and Prometheus textfile exports use atomic replacement. Baselines compare selected metadata for matching reachable hosts, not historical clock trends.

SSH host-key checking defaults to yes. Only use trusted hosts and trusted SSH options. Up to 256 hosts, 32 workers and 100 samples per host. Remote command output is captured in memory. Fleet pair comparisons remain quadratic. No remote SSH integration tests or long-duration benchmarks were performed. Tested locally with Python 3.13.

## License

GNU General Public License v3.0. See `LICENSE`.
