"""setup_firewall in the V-PROGRAM inits: only tcp/8443 opens connections, replies
to guest-opened connections get back in. Runs the real function from nix/init.sh
against an nft stub. The copies stay in the three inits because init-common.sh
also ships in the instance initrds, where a change would move their measurements."""

import os
import subprocess
from pathlib import Path

NIX = Path(__file__).resolve().parents[1] / "nix"
INITS = ["init.sh", "init-compose.sh", "init-gpu.sh"]
NFT_STUB = '#!/bin/sh\nif [ "$1" = -f ]; then cat >> "$LOG"; else echo "$*" >> "$LOG"; fi\n'


def _setup_firewall(name: str) -> str:
    text = (NIX / name).read_text()
    start = text.index("setup_firewall() {")
    return text[start : text.index("\n}\n", text.index("\nNFT\n", start)) + 3]


def test_copies_identical():
    assert len({_setup_firewall(name) for name in INITS}) == 1


def test_ruleset(tmp_path):
    nft, log, resolv = tmp_path / "nft", tmp_path / "log", tmp_path / "resolv.conf"
    nft.write_text(NFT_STUB)
    nft.chmod(0o755)
    resolv.write_text("nameserver 10.0.0.1\nnameserver 2001:db8::53\nnameserver 1.1.1.1;}\n")
    fragment = (
        _setup_firewall("init.sh")
        .replace("/bin/busybox insmod", "true")
        .replace("/bin/busybox ", "")
        .replace("/bin/nft", str(nft))
        .replace("/proc/sys/net/ipv4/ip_local_port_range", str(tmp_path / "range"))
        .replace("/etc/resolv.conf", str(resolv))
    )
    env = {**os.environ, "LOG": str(log)}
    subprocess.run(["sh", "-c", fragment + "setup_firewall"], env=env, check=True)  # noqa: S603, S607
    rules = log.read_text()
    assert "tcp dport 8443 accept" in rules
    assert "tcp dport 32768-60999 tcp flags & (syn | ack) != syn accept" in rules
    assert "ip saddr 10.0.0.1 udp sport 53 udp dport 32768-60999 accept" in rules
    assert "ip6 saddr 2001:db8::53 udp sport 53 udp dport 32768-60999 accept" in rules
    assert "1.1.1.1" not in rules
    assert all("saddr" in line for line in rules.splitlines() if "udp" in line)
