"""Opt-in real-worker regression for project release and durable program save.

Set GHIDRA_INSTALL_DIR and GHIDRA_MCP_TEST_JAR to an installed Ghidra and
the built engine jar. Only loopback workers and a fresh tmp_path are used.
"""

import json
import os
import pathlib
import socket
import subprocess
import time
import urllib.request

import pytest

from bridge_mcp_ghidra import project_sessions as ps


@pytest.mark.integration
def test_headless_save_and_reopen_on_another_worker(tmp_path, monkeypatch):
    install = os.environ.get("GHIDRA_INSTALL_DIR")
    jar_path = os.environ.get("GHIDRA_MCP_TEST_JAR")
    if not install or not jar_path:
        pytest.skip("Set GHIDRA_INSTALL_DIR and GHIDRA_MCP_TEST_JAR")
    ghidra = pathlib.Path(install).resolve()
    jar = pathlib.Path(jar_path).resolve()
    assert ghidra.is_dir() and jar.is_file()
    classpath = os.pathsep.join(
        map(
            str,
            [jar]
            + [
                p
                for family in ["Framework", "Features", "Processors"]
                for p in (ghidra / "Ghidra" / family).glob("*/lib/*.jar")
            ],
        )
    )

    def port():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    root = tmp_path
    projects = root / "projects"
    projects.mkdir()
    files = root / "files"
    files.mkdir()
    fixture = files / "fixture.bin"
    fixture.write_bytes(bytes.fromhex("b82a000000c3"))
    ports = [port(), port()]
    while ports[0] == ports[1]:
        ports[1] = port()
    urls = [f"http://127.0.0.1:{p}" for p in ports]
    monkeypatch.setenv("GHIDRA_MCP_WORKER_URLS", ",".join(urls))
    monkeypatch.setenv("GHIDRA_MCP_PROJECT_IDLE_SWEEP_SECONDS", "3600")
    monkeypatch.delenv("GHIDRA_MCP_AUTH_TOKEN", raising=False)
    workers = []
    logs = []
    try:
        for i, p in enumerate(ports):
            home = root / f"home-{i}"
            home.mkdir()
            env = dict(
                os.environ,
                HOME=str(home),
                GHIDRA_MCP_PROJECT_ROOT=str(projects),
                GHIDRA_MCP_FILE_ROOT=str(files),
                GHIDRA_MCP_ALLOW_SCRIPTS="0",
            )
            log = open(root / f"worker-{i}.log", "w+")
            logs.append(log)
            args = [
                "java",
                "-Xmx768m",
                "-Djava.awt.headless=true",
                f"-Duser.home={home}",
                f"-Dghidra.home={ghidra}",
                "-cp",
                classpath,
                "com.xebyte.headless.GhidraMCPHeadlessServer",
                "--port",
                str(p),
                "--bind",
                "127.0.0.1",
            ]
            workers.append(subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT))
        deadline = time.monotonic() + 35
        for url, w in zip(urls, workers):
            while True:
                if w.poll() is not None:
                    raise RuntimeError(f"worker exited {w.returncode}")
                try:
                    with urllib.request.urlopen(url + "/check_connection", timeout=1) as r:
                        if r.status == 200:
                            break
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError("worker startup timeout")
                time.sleep(0.5)
        print("Two isolated headless workers ready")
        ps.reset_for_tests()
        created = ps.create_project("lifecycle", str(projects))
        print("created", created)
        project_id = created["project_id"]
        lease = ps.checkout(project_id)

        def request(method, endpoint, **kwargs):
            result = ps._request(lease.worker_url, method, endpoint, **kwargs)
            print(endpoint, result)
            return result

        try:
            request(
                "POST",
                "/import_file",
                json_data={
                    "file_path": str(fixture),
                    "project_folder": "/",
                    "language": "x86:LE:64:default",
                    "compiler_spec": "gcc",
                    "auto_analyze": False,
                },
            )
            request(
                "POST",
                "/set_comment",
                json_data={
                    "address": "0x0",
                    "comment": "lifecycle persisted marker",
                    "type": "plate",
                    "program": "fixture.bin",
                },
            )
            request("POST", "/close_program", json_data={"name": "fixture.bin", "save": True})
        finally:
            ps.release_lease(lease)
        released = ps.release_project_session(project_id)
        print("released", released)
        assert released["released"]
        other = ps.create_project("other", str(projects))
        print("other", other)
        reopened = ps.ensure_session(project_id)
        print("reopened", reopened)
        assert reopened["worker_index"] != created["worker_index"]
        lease = ps.checkout(project_id)
        try:
            request("GET", "/open_program", params={"path": "/fixture.bin", "auto_analyze": "false"})
            result = request("GET", "/get_comment", params={"address": "0x0", "program": "fixture.bin"})
            assert "lifecycle persisted marker" in json.dumps(result)
        finally:
            ps.release_lease(lease)
        print("PASS: save, close, release, and reopen on another worker preserved marker")
    except Exception:
        for i, log in enumerate(logs):
            log.flush()
            log.seek(0)
            print("worker", i, "log tail:", log.read()[-3000:])
        raise
    finally:
        ps.reset_for_tests()
        for w in workers:
            if w.poll() is None:
                w.terminate()
        for w in workers:
            try:
                w.wait(timeout=8)
            except subprocess.TimeoutExpired:
                w.kill()
                w.wait()
        for log in logs:
            log.close()
