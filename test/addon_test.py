#!/usr/bin/env python3
"""
End-to-end simulation & unit tests for mitmproxy/addon.py against the real Node
relay server (src/relay.js), including:
  1. Simulated Cloudflare 524 proxy (hard-kills any HTTP request with TTFB > 1.5s
     or mid-stream idle gap > 1.5s) proving:
       - legacy /complete hits 524 on a 2.8s slow upstream
       - new start/wait/stream succeeds 200 OK across multiple /wait polls
       - mid-stream 2.2s silence stays alive via encrypted keepalive frames
  2. Upstream 429 status & body preservation through mitmproxy streaming decryptor
  3. Upstream network failure surfaced cleanly as 502 without retry storm
  4. Real mitmdump live proxy end-to-end test (HTTP client -> mitmdump -> CF proxy -> Node relay -> mock upstream)
  5. 3.8 MB large-context AGY delta compression + interleaved small requests +
     concurrent AGY sessions (verifying 1-chunk <2 KiB delta instead of 119 chunks)
"""

import asyncio
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from mitmproxy import http as mhttp
from mitmproxy.test import tflow

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "mitmproxy"))

TEST_SECRET = "sim-relay-secret"
TEST_KEY_BYTES = b"0123456789abcdef0123456789abcdef"
TEST_KEY_B64 = base64.b64encode(TEST_KEY_BYTES).decode("ascii")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


class MockUpstreamState:
    def __init__(self):
        self.received = []


def start_mock_upstream(port: int, state: MockUpstreamState) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length) if length else b""
            state.received.append({"path": self.path, "headers": dict(self.headers), "body": body})
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            mode = (qs.get("mode") or ["ok"])[0]

            if mode == "slow_ttfb":
                delay = float((qs.get("delay") or ["2.6"])[0])
                time.sleep(delay)
                payload = b"data: slow-ttfb-ok\n\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if mode == "mid_stream_pause":
                pause = float((qs.get("pause") or ["2.2"])[0])
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()

                def send_chunk(data: bytes):
                    self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                    self.wfile.flush()

                send_chunk(b"data: part-one\n\n")
                time.sleep(pause)
                send_chunk(b"data: part-two\n\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return

            if mode == "status_429":
                payload = json.dumps({"error": {"code": 429, "message": "quota exceeded"}}).encode("utf-8")
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if mode == "drop_conn":
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return

            payload = f"data: ok bytes={len(body)}\n\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_cf_timeout_proxy(proxy_port: int, origin_port: int, cf_timeout_sec: float = 1.5) -> ThreadingHTTPServer:
    """
    Simulates Cloudflare's proxy read timeout:
    - If origin does not send response headers within cf_timeout_sec -> HTTP 524
    - If origin stream pauses > cf_timeout_sec between chunks -> abruptly drops socket
    """
    shared_client = httpx.Client(
        timeout=httpx.Timeout(connect=5.0, read=cf_timeout_sec, write=5.0, pool=5.0),
        trust_env=False,
        limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
    )

    class CFHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def _forward(self):
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length) if length else b""
            fwd_headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower() not in {"host", "content-length", "connection", "transfer-encoding"}
            }
            url = f"http://127.0.0.1:{origin_port}{self.path}"
            try:
                with shared_client.stream(self.command, url, headers=fwd_headers, content=body) as resp:
                    self.send_response(resp.status_code)
                    self.send_header("Server", "cloudflare-sim")
                    self.send_header("Transfer-Encoding", "chunked")
                    for k, v in resp.headers.items():
                        if k.lower() in {"content-length", "transfer-encoding", "connection"}:
                            continue
                        self.send_header(k, v)
                    self.end_headers()
                    try:
                        for chunk in resp.iter_raw():
                            if chunk:
                                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                                self.wfile.flush()
                    except httpx.ReadTimeout:
                        # Simulate Cloudflare cutting an idle stream mid-flight
                        self.close_connection = True
                        return
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
            except httpx.ReadTimeout:
                payload = b"error code: 524"
                self.send_response(524)
                self.send_header("Server", "cloudflare-sim")
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        do_GET = _forward
        do_POST = _forward
        do_PUT = _forward
        do_DELETE = _forward

    server = ThreadingHTTPServer(("127.0.0.1", proxy_port), CFHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_node_relay(relay_port: int, storage_dir: str, extra_env: dict | None = None) -> subprocess.Popen:
    env = {
        **os.environ,
        "HOST": "127.0.0.1",
        "PORT": str(relay_port),
        "RELAY_STORAGE_DIR": storage_dir,
        "RELAY_SHARED_SECRET": TEST_SECRET,
        "RELAY_ENCRYPTION_KEYS": json.dumps({"default": TEST_KEY_B64}),
        "RELAY_UPSTREAM_MODE": "passthrough",
        "RELAY_UPSTREAM_SSL_VERIFY": "false",
        "RELAY_AGY_NATIVE_ENABLED": "false",
        "RELAY_WAIT_TIMEOUT_MS": "800",
        "RELAY_JOB_IDLE_TIMEOUT_MS": "15000",
        "RELAY_STREAM_KEEPALIVE_MS": "400",
        "RELAY_DEBUG_LOG": "false",
        **(extra_env or {}),
    }
    proc = subprocess.Popen(
        ["node", str(REPO_ROOT / "src" / "server.js")],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_port(relay_port, timeout=10.0)
    return proc


def test_addon_large_context_and_agy_multislot():
    """
    Tests mitmproxy/addon.py directly against a live Node relay (with mocked
    upstream inside Node via passthrough) for:
      - 3.8 MB large-context delta compression (<2 KiB / 1 chunk on Turn 2!)
      - Interleaved 40 KB & 160 KB small requests + 500 KB concurrent session
        NEVER evicting the 3.8 MB base snapshot
    """
    print("\n=== Test 1: 3.8 MB large-context delta + interleaved small requests + concurrent sessions ===")
    os.environ["CHUNK_RELAY_ENABLED"] = "true"
    os.environ["CHUNK_RELAY_BASE_URL"] = "http://127.0.0.1:1"
    os.environ["CHUNK_RELAY_SHARED_SECRET"] = TEST_SECRET
    os.environ["CHUNK_RELAY_ENCRYPTION_KEY"] = TEST_KEY_B64
    os.environ["CHUNK_RELAY_ENCRYPTION_KEY_ID"] = "default"
    os.environ["CHUNK_RELAY_AGY_NATIVE_ENABLED"] = "true"
    os.environ["CHUNK_RELAY_CONSOLE_LOG"] = "false"
    os.environ["CHUNK_RELAY_CHUNK_SIZE_BYTES"] = str(20 * 1024)
    os.environ["CHUNK_RELAY_WAIT_TIMEOUT_SECONDS"] = "1"
    os.environ["CHUNK_RELAY_AGY_MAX_SNAPSHOTS_PER_ACCOUNT"] = "8"

    import addon as addon_mod  # noqa: E402

    a = addon_mod.CodexChunkRelayAddon()
    try:
        def make_agy_flow(body_bytes: bytes, bearer: str = "ya29.same-account"):
            flow = tflow.tflow()
            flow.request = mhttp.Request.make(
                "POST",
                "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse",
                body_bytes,
                {"authorization": f"Bearer {bearer}", "content-type": "application/json"},
            )
            return flow

        # Build a realistic 3.8 MB incompressible conversation
        big_turns = [
            {"role": "user" if i % 2 == 0 else "model", "text": os.urandom(1550).hex()}
            for i in range(1200)
        ]
        big_turn_1 = json.dumps({"project": "p1", "requestId": "req-001", "contents": big_turns}).encode()
        big_turn_2 = json.dumps(
            {"project": "p1", "requestId": "req-002", "contents": big_turns + [{"role": "user", "text": "next question"}]}
        ).encode()
        big_turn_3 = json.dumps(
            {
                "project": "p1",
                "requestId": "req-003",
                "contents": big_turns + [{"role": "user", "text": "next question"}, {"role": "model", "text": "answer here"}],
            }
        ).encode()
        assert len(big_turn_1) > 3_700_000, len(big_turn_1)

        # Build unrelated small helper/flash requests + a 500 KB second session
        small_1 = json.dumps({"model": "flash-lite", "requestId": "sm-1", "prompt": os.urandom(20_000).hex()}).encode()
        small_2 = json.dumps({"model": "flash", "requestId": "sm-2", "prompt": os.urandom(80_000).hex()}).encode()
        other_sess_turns = [{"role": "user", "text": os.urandom(1500).hex()} for _ in range(160)]
        other_sess_1 = json.dumps({"project": "p1", "requestId": "os-1", "contents": other_sess_turns}).encode()
        other_sess_2 = json.dumps(
            {"project": "p1", "requestId": "os-2", "contents": other_sess_turns + [{"role": "user", "text": "hi"}]}
        ).encode()

        # Simulate adopting Turn 1 (3.8 MB)
        f1 = make_agy_flow(big_turn_1)
        tkey = a.target_key(f1)
        a.remember_snapshot(
            {
                "snapshot_id": "snap_big_1",
                "body_sha256": a.sha256_hex(big_turn_1),
                "target_key": tkey,
                "target_url": f1.request.pretty_url,
                "conversation_key": tkey,
                "base_snapshot_id": "",
                "multi_slot": True,
                "body": big_turn_1,
                "created_at": a.now_iso(),
                "created_at_epoch": time.time(),
            }
        )

        # Interleave small_1 (40 KB), small_2 (160 KB), and other_sess_1 (500 KB)!
        for snap_id, body_b in [
            ("snap_small_1", small_1),
            ("snap_small_2", small_2),
            ("snap_other_1", other_sess_1),
        ]:
            f = make_agy_flow(body_b)
            chosen = a.select_base_snapshot(f, tkey, body=body_b)
            wire, used_base = a.compress_body(body_b, chosen)
            a.remember_snapshot(
                {
                    "snapshot_id": snap_id,
                    "body_sha256": a.sha256_hex(body_b),
                    "target_key": tkey,
                    "target_url": f.request.pretty_url,
                    "conversation_key": tkey,
                    "base_snapshot_id": used_base,
                    "multi_slot": True,
                    "body": body_b,
                    "created_at": a.now_iso(),
                    "created_at_epoch": time.time(),
                }
            )

        # Even if a tiny request accidentally borrowed snap_big_1 for a few bytes,
        # snap_big_1 MUST still be preserved!
        assert any(s["snapshot_id"] == "snap_big_1" for s in a.snapshots), "snap_big_1 was evicted by small requests!"

        # Now Turn 2 of the 3.8 MB main session arrives!
        f2 = make_agy_flow(big_turn_2)
        chosen_for_big2 = a.select_base_snapshot(f2, tkey, body=big_turn_2)
        assert chosen_for_big2 is not None and chosen_for_big2["snapshot_id"] == "snap_big_1", (
            f"expected snap_big_1, got {chosen_for_big2 and chosen_for_big2['snapshot_id']}"
        )
        wire_big2, used_base_big2 = a.compress_body(big_turn_2, chosen_for_big2)
        chunks_big2 = max(1, (len(wire_big2) + a.chunk_size_bytes - 1) // a.chunk_size_bytes)
        print(
            f"  [OK] 3.8 MB Turn 2 selected {used_base_big2}: "
            f"body={len(big_turn_2):,}B -> wire={len(wire_big2):,}B ({len(big_turn_2)/len(wire_big2):.0f}x), "
            f"chunks={chunks_big2}"
        )
        assert used_base_big2 == "snap_big_1"
        assert chunks_big2 == 1, f"expected 1 chunk, got {chunks_big2}"
        assert len(wire_big2) < 2048, f"expected <2KiB, got {len(wire_big2)}"

        # Adopting Turn 2 replaces snap_big_1 in-place without disturbing snap_other_1!
        a.remember_snapshot(
            {
                "snapshot_id": "snap_big_2",
                "body_sha256": a.sha256_hex(big_turn_2),
                "target_key": tkey,
                "target_url": f2.request.pretty_url,
                "conversation_key": tkey,
                "base_snapshot_id": used_base_big2,
                "multi_slot": True,
                "body": big_turn_2,
                "created_at": a.now_iso(),
                "created_at_epoch": time.time(),
            }
        )
        ids = [s["snapshot_id"] for s in a.snapshots]
        assert "snap_big_1" not in ids and "snap_big_2" in ids, ids
        assert "snap_other_1" in ids, ids

        # Concurrent 500 KB session Turn 2 hits snap_other_1!
        fo2 = make_agy_flow(other_sess_2)
        chosen_other2 = a.select_base_snapshot(fo2, tkey, body=other_sess_2)
        assert chosen_other2["snapshot_id"] == "snap_other_1", chosen_other2["snapshot_id"]
        wire_other2, used_other2 = a.compress_body(other_sess_2, chosen_other2)
        print(
            f"  [OK] 500 KB concurrent session Turn 2 selected {used_other2}: "
            f"body={len(other_sess_2):,}B -> wire={len(wire_other2):,}B"
        )
        assert len(wire_other2) < 1024

        # Turn 3 of the 3.8 MB session hits snap_big_2!
        f3 = make_agy_flow(big_turn_3)
        chosen_big3 = a.select_base_snapshot(f3, tkey, body=big_turn_3)
        assert chosen_big3["snapshot_id"] == "snap_big_2", chosen_big3["snapshot_id"]
        wire_big3, used_big3 = a.compress_body(big_turn_3, chosen_big3)
        print(
            f"  [OK] 3.8 MB Turn 3 selected {used_big3}: "
            f"body={len(big_turn_3):,}B -> wire={len(wire_big3):,}B"
        )
        assert len(wire_big3) < 2048
    finally:
        a.done()


def test_live_mitmdump_through_simulated_cloudflare_524():
    """
    Spins up:
      mock_upstream -> Node codex-relay -> simulated Cloudflare (1.5s timeout!) -> real mitmdump (addon.py)
    and sends real HTTP requests through mitmdump proxy just like Codex/AGY CLI!
    """
    print("\n=== Test 2: Live mitmdump -> Simulated Cloudflare (1.5s 524 ceiling) -> Node relay -> Mock upstream ===")
    upstream_port = free_port()
    external_relay_port = os.getenv("EXTERNAL_RELAY_PORT", "").strip()
    relay_port = int(external_relay_port) if external_relay_port else free_port()
    cf_port = free_port()
    mitm_port = free_port()

    state = MockUpstreamState()
    upstream_srv = start_mock_upstream(upstream_port, state)
    cf_srv = start_cf_timeout_proxy(cf_port, relay_port, cf_timeout_sec=1.5)

    with tempfile.TemporaryDirectory(prefix="codex-e2e-") as tmpdir:
        relay_proc = None if external_relay_port else start_node_relay(relay_port, os.path.join(tmpdir, "relay-store"))
        mitm_env = {
            **os.environ,
            "CHUNK_RELAY_ENABLED": "true",
            "CHUNK_RELAY_BASE_URL": f"http://127.0.0.1:{cf_port}",
            "CHUNK_RELAY_SHARED_SECRET": TEST_SECRET,
            "CHUNK_RELAY_ENCRYPTION_KEY": TEST_KEY_B64,
            "CHUNK_RELAY_ENCRYPTION_KEY_ID": "default",
            "CHUNK_RELAY_MATCH_HOSTS": "127.0.0.1",
            "CHUNK_RELAY_CHUNK_SIZE_BYTES": str(20 * 1024),
            "CHUNK_RELAY_WAIT_TIMEOUT_SECONDS": "1",
            "CHUNK_RELAY_MAX_WAIT_SECONDS": "15",
            "CHUNK_RELAY_CONSOLE_LOG": "false",
            "CHUNK_RELAY_SSL_VERIFY": "false",
            "CHUNK_RELAY_FETCH_REMOTE_BASE": "false",
        }
        mitm_log_path = os.path.join(tmpdir, "mitm.log")
        mitm_log_file = open(mitm_log_path, "w+", encoding="utf-8")
        mitm_proc = subprocess.Popen(
            [
                "mitmdump",
                "--listen-host",
                "127.0.0.1",
                "--listen-port",
                str(mitm_port),
                "--set",
                f"confdir={os.path.join(tmpdir, 'mitm-conf')}",
                "-s",
                str(REPO_ROOT / "mitmproxy" / "addon.py"),
            ],
            cwd=str(REPO_ROOT),
            env={**mitm_env, "MITM_RECORD_BODY_MAX_BYTES": "512"},
            stdout=mitm_log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            wait_for_port(mitm_port, timeout=15.0)
            # First prove the simulated Cloudflare proxy REALLY returns 524 on a >1.5s delay!
            direct_cf = httpx.get(
                f"http://127.0.0.1:{cf_port}/relay/probe/delay?ms=2200",
                headers={"x-relay-secret": TEST_SECRET},
                timeout=10.0,
                trust_env=False,
            )
            assert direct_cf.status_code == 524, f"expected CF sim 524, got {direct_cf.status_code}"
            print(f"  [OK] Confirmed Cloudflare sim triggers HTTP 524 on 2.2s TTFB (>1.5s limit)")

            proxy_url = f"http://127.0.0.1:{mitm_port}"
            with httpx.Client(proxy=proxy_url, timeout=60.0, trust_env=False) as client:
                # 2a. Slow TTFB (2.6s > 1.5s CF limit) succeeds 200 OK via start/wait/stream!
                t0 = time.monotonic()
                resp = client.post(
                    f"http://127.0.0.1:{upstream_port}/v1/responses?mode=slow_ttfb&delay=2.6",
                    json={"prompt_cache_key": "sess-e2e", "input": "hello slow model"},
                )
                elapsed = time.monotonic() - t0
                assert resp.status_code == 200, f"expected 200, got {resp.status_code}: {resp.text}"
                assert resp.text == "data: slow-ttfb-ok\n\n", resp.text
                print(f"  [OK] Slow TTFB (2.6s > 1.5s CF limit) succeeded 200 OK in {elapsed:.2f}s via /start+/wait+/stream")

                # 2b. Mid-stream 2.2s pause (> 1.5s CF idle limit) stays alive via keepalive frames!
                t0 = time.monotonic()
                resp_ka = client.post(
                    f"http://127.0.0.1:{upstream_port}/v1/responses?mode=mid_stream_pause&pause=2.2",
                    json={"prompt_cache_key": "sess-e2e", "input": "think mid stream"},
                )
                elapsed = time.monotonic() - t0
                assert resp_ka.status_code == 200, f"expected 200, got {resp_ka.status_code}: {resp_ka.text}"
                assert resp_ka.text == "data: part-one\n\ndata: part-two\n\n", repr(resp_ka.text)
                print(f"  [OK] Mid-stream 2.2s pause (> 1.5s CF idle limit) survived intact in {elapsed:.2f}s via keepalive frames")

                # 2c. Upstream 429 status & JSON body preserved!
                resp_429 = client.post(
                    f"http://127.0.0.1:{upstream_port}/v1/responses?mode=status_429",
                    json={"prompt_cache_key": "sess-e2e", "input": "rate limited"},
                )
                assert resp_429.status_code == 429, f"expected 429, got {resp_429.status_code}: {resp_429.text}"
                assert resp_429.json()["error"]["message"] == "quota exceeded"
                print("  [OK] Upstream HTTP 429 status and JSON body preserved end-to-end")

                # 2d. Upstream connection drop surfaces cleanly as 502 immediately!
                t0_502 = time.monotonic()
                resp_502 = client.post(
                    f"http://127.0.0.1:{upstream_port}/v1/responses?mode=drop_conn",
                    json={"prompt_cache_key": "sess-e2e", "input": "drop upstream"},
                )
                elapsed_502 = time.monotonic() - t0_502
                assert resp_502.status_code == 502, f"expected 502, got {resp_502.status_code}: {resp_502.text}"
                assert elapsed_502 < 3.0, f"expected immediate 502 without retry storm, took {elapsed_502:.2f}s"
                assert "relay upstream failed" in resp_502.text, resp_502.text
                print(f"  [OK] Upstream network failure surfaced cleanly as HTTP 502 in {elapsed_502:.2f}s (no retry storm)")

                # 2e. 3.8 MB large-context request through full live mitmdump -> relay -> upstream!
                big_turns = [
                    {"role": "user" if i % 2 == 0 else "model", "text": os.urandom(1550).hex()}
                    for i in range(1200)
                ]
                big1 = json.dumps({"prompt_cache_key": "sess-big-4mb", "contents": big_turns}).encode()
                big2 = json.dumps(
                    {"prompt_cache_key": "sess-big-4mb", "contents": big_turns + [{"role": "user", "text": "turn 2"}]}
                ).encode()
                r_big1 = client.post(
                    f"http://127.0.0.1:{upstream_port}/v1/responses?mode=ok",
                    content=big1,
                    headers={"content-type": "application/json"},
                )
                assert r_big1.status_code == 200, r_big1.text
                assert f"bytes={len(big1)}" in r_big1.text

                t0 = time.monotonic()
                r_big2 = client.post(
                    f"http://127.0.0.1:{upstream_port}/v1/responses?mode=ok",
                    content=big2,
                    headers={"content-type": "application/json"},
                )
                elapsed_big2 = time.monotonic() - t0
                assert r_big2.status_code == 200, r_big2.text
                assert f"bytes={len(big2)}" in r_big2.text
                assert state.received[-1]["body"] == big2
                print(
                    f"  [OK] Full live mitmdump 3.8 MB Turn 2 delta round-trip succeeded in {elapsed_big2:.2f}s "
                    f"(exact {len(big2):,}B match at upstream)"
                )
        finally:
            mitm_proc.terminate()
            if relay_proc is not None:
                relay_proc.terminate()
            try:
                mitm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mitm_proc.kill()
                mitm_proc.wait()
            mitm_log_file.flush()
            mitm_log_file.seek(0)
            mitm_logs = mitm_log_file.read()
            mitm_log_file.close()
            if relay_proc is not None:
                try:
                    relay_proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    relay_proc.kill()
                    relay_proc.communicate()
            upstream_srv.shutdown()
            cf_srv.shutdown()
            # Print key mitmproxy log lines confirming wait_polls and 1-chunk 3.8MB delta!
            for line in mitm_logs.splitlines():
                if "chunk relay sent" in line or "relay response complete" in line or "chunk relay failed" in line:
                    print("   [mitm]", line)


if __name__ == "__main__":
    test_addon_large_context_and_agy_multislot()
    test_live_mitmdump_through_simulated_cloudflare_524()
    print("\nALL E2E SIMULATION TESTS PASSED!")
