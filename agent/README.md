# cloudguard-agent

```
cloudguard-agent run --config /etc/cloudguard/agent.toml          # monitor this Linux host
cloudguard-agent simulate --scenario cpu-spike --security weak --events bruteforce
cloudguard-agent simulate --keys-file keys.txt                   # one simulated agent per key
```

What a real agent sends (Ubuntu 24.04 LTS):
- metrics every 30 s;
- a security assessment (6 checks) at start-up and every 15 min;
- SSH and sudo events from the systemd journal every cycle (minimised: no raw lines, no command
  lines, no names of non-existent accounts; cursor stored in `state_dir`).

Configuration: TOML (see `packaging/agent.example.toml`) or environment variables
`CLOUDGUARD_SERVER_URL`, `CLOUDGUARD_API_KEY`, `CLOUDGUARD_CA_CERT`, `CLOUDGUARD_INTERVAL` (5–30 s),
`CLOUDGUARD_ASSESSMENT_INTERVAL` (60–86400 s). HTTPS is required except to a loopback address, and
certificate verification cannot be disabled.

Simulator options: `--scenario normal|cpu-spike|memory-pressure|disk-full|all-high`,
`--security hardened|mixed|weak|off`, `--events quiet|normal|bruteforce`.

Installation on a host: `sudo bash packaging/install.sh --server-url https://HOST:8443 --ca-cert root.crt`
(least privilege: user `cloudguard`, groups `adm` + `systemd-journal`, sudo for exactly
`sshd -T` and `ufw status verbose`, hardened systemd unit). Remove with `sudo bash packaging/uninstall.sh`.
See the main README, section "Real Ubuntu 24.04 agent".
