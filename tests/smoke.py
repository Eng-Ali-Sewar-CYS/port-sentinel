"""Use a single local test service; no external targets."""
import json
import socket
import subprocess
import sys
import threading
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
with socket.socket() as listener, socket.socket() as closed:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    closed.bind(("127.0.0.1", 0))  # reserved, but not listening
    port = listener.getsockname()[1]
    closed_port = closed.getsockname()[1]

    def answer():
        conn, _ = listener.accept()
        with conn:
            conn.sendall(b"SSH-2.0-QA-Test\r\n")

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    result = subprocess.run(
        [str(binary), "127.0.0.1", "--ports", f"{port},{closed_port}", "--timeout", "1000", "--json"],
        capture_output=True, text=True, timeout=15, check=True,
    )
    thread.join(10)
    report = json.loads(result.stdout)
    assert report["ports_scanned"] == 2
    assert len(report["open_ports"]) == 1
    found = report["open_ports"][0]
    assert found["port"] == port and found["service"] == "ssh"
    assert "QA-Test" in found["banner"]

invalid = subprocess.run(
    [str(binary), "127.0.0.1", "--ports", "0"], capture_output=True, text=True, timeout=5,
)
assert invalid.returncode == 2 and "invalid --ports" in invalid.stderr
print("PASS: local open/closed port, SSH banner, JSON report, invalid port rejection")
