#!/usr/bin/env python3
"""Wave 16 Track 8: Live C10K + Multi-Concurrency + TLS 1.3 Benchmark Runner."""
import json
import os
import platform
import subprocess
import sys
import time


def run_cmd(cmd):
    return subprocess.check_output(cmd, text=True).strip()


def parse_json_line(out, prefix):
    for line in out.splitlines():
        if line.startswith(prefix):
            return json.loads(line[len(prefix):].strip())
    raise RuntimeError(f"Missing {prefix} in output:\n{out}")


def bench_server(bin_path, srv_cmd, conc, reqs):
    proc = subprocess.Popen(srv_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"Server failed to start: {ready}"
        port = ready.split()[1]
        out = run_cmd([bin_path, "--client", port, str(conc), str(reqs)])
        return parse_json_line(out, "CLI_JSON")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    os.makedirs("bench", exist_ok=True)
    bin_c = "/tmp/w16_c10k_bench_bin"
    bin_tls = "/tmp/w16_c10k_bench_tls_bin"
    subprocess.check_call([
        "gcc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
        "bench/wave16_c10k_bench.c", "-o", bin_c,
    ])
    has_tls = False
    if os.path.exists("/usr/include/openssl/ssl.h"):
        subprocess.check_call([
            "gcc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-DISURUS_TLS_OPENSSL", "bench/wave16_c10k_bench.c", "-lssl", "-lcrypto", "-o", bin_tls,
        ])
        has_tls = True

    c10k = parse_json_line(run_cmd([bin_c, "--c10k"]), "C10K_JSON")
    tls_res = parse_json_line(run_cmd([bin_tls, "--tls"]), "TLS_JSON") if has_tls else None

    node_srv = (
        "const http=require('http');"
        "const s=http.createServer((q,r)=>{r.writeHead(200,{'Content-Type':'text/plain','Content-Length':2});r.end('ok');});"
        "s.listen(0,'127.0.0.1',()=>{console.log('READY '+s.address().port);});"
    )
    py_srv = (
        "import asyncio\n"
        "RESP=b'HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\nContent-Length: 2\\r\\nConnection: keep-alive\\r\\n\\r\\nok'\n"
        "async def h(r,w):\n"
        "  try:\n"
        "    while True:\n"
        "      d=await r.read(4096)\n"
        "      if not d: break\n"
        "      w.write(RESP*max(1,d.count(b'\\r\\n\\r\\n')))\n"
        "      await w.drain()\n"
        "  finally: w.close()\n"
        "async def m():\n"
        "  s=await asyncio.start_server(h,'127.0.0.1',0)\n"
        "  print('READY',s.sockets[0].getsockname()[1],flush=True)\n"
        "  async with s: await s.serve_forever()\n"
        "asyncio.run(m())\n"
    )

    h2h = []
    for conc in (64, 512):
        isr = bench_server(bin_c, [bin_c, "--server", "0"], conc, 20000)
        h2h.append(("Isurus C99 `epoll`", conc, isr))
        try:
            nd = bench_server(bin_c, ["node", "-e", node_srv], conc, 20000)
            h2h.append(("Node.js `http`", conc, nd))
        except Exception:
            pass
        py = bench_server(bin_c, [sys.executable, "-c", py_srv], conc, 10000)
        h2h.append(("Python `asyncio`", conc, py))

    os.remove(bin_c)
    if has_tls and os.path.exists(bin_tls):
        os.remove(bin_tls)

    cpu = "Unknown"
    if os.path.exists("/proc/cpuinfo"):
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    vcpus = os.cpu_count() or 1
    gcc_v = run_cmd(["gcc", "--version"]).splitlines()[0]
    py_v = platform.python_version()
    try:
        node_v = run_cmd(["node", "--version"])
    except Exception:
        node_v = "N/A"
    ulimit_n = run_cmd(["sh", "-c", "ulimit -n"])

    lines = [
        "# Isurus Wave 16 — Live C10K+, HTTP/1.1 & TLS 1.3 Benchmark Report",
        "",
        "Measured live on Linux loopback (`127.0.0.1`–`127.0.0.3`) with zero fabricated numbers.",
        "",
        "## Host Environment",
        f"- **CPU**: `{cpu}` (`{vcpus}` vCPUs)",
        f"- **OS / Kernel**: `{platform.system()} {platform.release()} ({platform.machine()})`",
        f"- **`ulimit -n`**: `{ulimit_n}`",
        f"- **Compilers / Runtimes**: `{gcc_v}`, `Python {py_v}`, `Node.js {node_v}`",
        "",
        "## Benchmark A — Live C10K Idle Connections (`10,000` Simultaneous Loopback Sockets)",
        "| Metric | Measured Value |",
        "|---|---|",
        f"| Connected / Failed | `{c10k['connected']:,}` / `{c10k['failed']}` |",
        f"| Connect Time (`10,000` TCP sockets) | `{c10k['connect_ms']:.2f} ms` (`{c10k['conns_per_sec']:,.1f} conns/s`) |",
        f"| Server `VmRSS` Before / After / Delta | `{c10k['srv_rss_before_kib']} KiB` / `{c10k['srv_rss_after_kib']} KiB` / `{c10k['srv_rss_delta_kib']} KiB` |",
        f"| Server Memory per Idle Connection | **`{c10k['kib_per_conn']:.3f} KiB/conn`** |",
        f"| Active HTTP/1.1 Keep-Alive Under C10K (`c=64`, `20,000` reqs) | **`{c10k['active_rps']:,.1f} req/s`** (`p50={c10k['active_p50_us']} µs`, `p99={c10k['active_p99_us']} µs`) |",
        "",
        "## Benchmark B — Head-to-Head Multi-Concurrency HTTP/1.1 Keep-Alive",
        "| Server | Concurrency | Requests | Throughput (req/s) | p50 (µs) | p99 (µs) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, conc, res in h2h:
        lines.append(
            f"| {name} | `{conc}` | `{res['done']:,}` | **`{res['rps']:,.1f}`** | `{res['p50_us']}` | `{res['p99_us']}` |"
        )
    if tls_res:
        lines += [
            "",
            "## Benchmark C — Live TLS 1.3 Server Termination (`-DISURUS_TLS_OPENSSL`)",
            "| Metric | Measured Value |",
            "|---|---|",
            f"| OpenSSL / Protocol / Cipher | `{tls_res['openssl']}` / `{tls_res['version']}` / `{tls_res['cipher']}` |",
            f"| Full TLS 1.3 Handshakes (tickets disabled) | **`{tls_res['hs_per_sec']:,.1f} handshakes/s`** (`{tls_res['handshakes']}` handshakes) |",
            f"| Keep-Alive HTTPS Throughput (`{tls_res['ka_reqs']:,}` reqs) | **`{tls_res['ka_rps']:,.1f} req/s`** |",
        ]
    lines += [
        "",
        "## Reproduce",
        "```sh",
        "python3 bench/wave16_c10k_bench.py",
        "```",
        "",
    ]
    with open("bench/WAVE16_C10K_BENCHMARK.md", "w") as f:
        f.write("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
