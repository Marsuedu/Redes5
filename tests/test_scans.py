import os
import sys
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def run(cmd, cwd):
    print(f"Running: {' '.join(cmd)}")
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def test_localhost_full_range():
    out_json = PROJECT_ROOT / "results.json"
    out_csv = PROJECT_ROOT / "results.csv"
    if out_json.exists():
        out_json.unlink()
    if out_csv.exists():
        out_csv.unlink()

    cmd = [
        PYTHON,
        "-m",
        "src.port_scanner",
        "--host",
        "127.0.0.1",
        "--ports",
        "1-1024",
        "--protocol",
        "both",
        "--timeout",
        "0.5",
        "--workers",
        "200",
        "--verbose",
        "--out-json",
        str(out_json),
        "--out-csv",
        str(out_csv),
    ]
    res = run(cmd, cwd=str(PROJECT_ROOT))
    print(res.stdout)
    print(res.stderr)
    assert res.returncode == 0
    assert out_json.exists()
    assert out_csv.exists()


def test_tcp_single_port():
    cmd = [
        PYTHON,
        "-m",
        "src.port_scanner",
        "--host",
        "127.0.0.1",
        "--ports",
        "22",
        "--protocol",
        "tcp",
        "--timeout",
        "1",
    ]
    res = run(cmd, cwd=str(PROJECT_ROOT))
    print(res.stdout)
    assert res.returncode == 0


def test_udp_dns_example():
    cmd = [
        PYTHON,
        "-m",
        "src.port_scanner",
        "--host",
        "127.0.0.1",
        "--ports",
        "53",
        "--protocol",
        "udp",
        "--timeout",
        "1",
    ]
    res = run(cmd, cwd=str(PROJECT_ROOT))
    print(res.stdout)
    assert res.returncode == 0


def test_malformed_range():
    cmd = [
        PYTHON,
        "-m",
        "src.port_scanner",
        "--host",
        "127.0.0.1",
        "--ports",
        "1000-500",
    ]
    res = run(cmd, cwd=str(PROJECT_ROOT))
    print(res.stdout)
    print(res.stderr)
    # argparse will exit with non-zero and print error
    assert res.returncode != 0


if __name__ == "__main__":
    # Allow running as a script
    test_localhost_full_range()
    test_tcp_single_port()
    test_udp_dns_example()
    test_malformed_range()
    print("All tests executed.")
