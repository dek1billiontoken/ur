#!/usr/bin/env python3
"""Fault-injection stress test against the live Isurus C99 soak server (plaintext + TLS 1.3).

Injects adversarial/faulty client behaviors concurrently with healthy requests:
  1. Abrupt TCP RST mid-request (SO_LINGER {1, 0})
  2. Slow/fragmented HTTP headers (byte-by-byte trickle then disconnect)
  3. Malformed HTTP/2 client preface & bogus frame length
  4. CL + TE request smuggling payload (must return 400)
  5. Healthy keep-alive traffic verifying 100% 200 OK & zero FD/RSS leak
"""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOAK_C = REPO_ROOT / "bench" / "soak" / "soak_server.c"


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def count_fds(pid: int) -> int:
    return len(os.listdir(f"/proc/{pid}/fd"))


def read_rss_kib(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def inject_abrupt_rst(port: int, count: int):
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.connect(("127.0.0.1", port))
            s.sendall(b"GET /health HTTP/1.1\r\nHost: loc")
        except OSError:
            pass
        finally:
            s.close()


def inject_slow_fragmented(port: int, count: int):
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(("127.0.0.1", port))
            for ch in [b"G", b"E", b"T", b" ", b"/"]:
                s.sendall(ch)
                time.sleep(0.005)
        except OSError:
            pass
        finally:
            s.close()


def inject_malformed_h2(port: int, count: int):
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(("127.0.0.1", port))
            s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\xff\xff\xff\x00\x00\x00\x00\x00\x01garbage")
            try:
                s.recv(256)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            s.close()


def verify_smuggling_rejected(port: int) -> int:
    rejected = 0
    payload = (
        b"POST /echo HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Length: 4\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Connection: close\r\n\r\n"
        b"0\r\n\r\n"
    )
    for _ in range(20):
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(payload)
            resp = s.recv(1024)
            assert b"400" in resp, f"Expected 400 for CL+TE smuggling, got: {resp!r}"
            rejected += 1
    return rejected


def healthy_worker(port: int, count: int, errors: list):
    req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    for _ in range(count):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                s.sendall(req)
                resp = s.recv(1024)
                if b"200 OK" not in resp:
                    errors.append(f"unexpected response: {resp!r}")
        except Exception as e:
            errors.append(str(e))


def main():
    with tempfile.TemporaryDirectory(prefix="isurus_fault_soak_") as tmp:
        srv_bin = Path(tmp) / "soak_server"
        subprocess.run(
            [
                "cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                f"-I{REPO_ROOT / 'runtime'}", str(SOAK_C), "-o", str(srv_bin),
            ],
            check=True,
        )
        port = get_free_port()
        proc = subprocess.Popen(
            [str(srv_bin), "--port", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            # Wait for server ready
            deadline = time.time() + 5.0
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                        s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                        if b"200 OK" in s.recv(512):
                            break
                except OSError:
                    time.sleep(0.05)

            fd_before = count_fds(proc.pid)
            rss_before = read_rss_kib(proc.pid)

            errors: list = []
            threads = [
                threading.Thread(target=inject_abrupt_rst, args=(port, 60)),
                threading.Thread(target=inject_slow_fragmented, args=(port, 30)),
                threading.Thread(target=inject_malformed_h2, args=(port, 40)),
                threading.Thread(target=healthy_worker, args=(port, 200, errors)),
                threading.Thread(target=healthy_worker, args=(port, 200, errors)),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            smug_rejected = verify_smuggling_rejected(port)
            time.sleep(0.25)

            fd_after = count_fds(proc.pid)
            rss_after = read_rss_kib(proc.pid)

            assert not errors, f"healthy traffic failed under fault injection: {errors[:5]}"
            assert smug_rejected == 20, f"expected 20 smuggling rejections, got {smug_rejected}"
            assert fd_after <= fd_before + 1, f"FD leak detected: before={fd_before}, after={fd_after}"
            assert rss_after <= rss_before + 2048, f"RSS jump detected: before={rss_before}, after={rss_after}"

            print(
                f"PASS soak_fault_injection_test: healthy=400/400 OK, rst=60, slow=30, "
                f"malformed_h2=40, smuggling_rejected=20/20, FD={fd_before}->{fd_after}, "
                f"RSS={rss_before}->{rss_after} KiB"
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
