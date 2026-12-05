"""Opt-in native engine regression for project release, options and durable save.

Set GHIDRA_INSTALL_DIR and GHIDRA_MCP_TEST_JAR to an installed Ghidra and
the built engine jar. Only loopback workers and a fresh tmp_path are used.
"""

import json
import os
import pathlib
import socket
import subprocess
import time
import urllib.parse
import urllib.request

import pytest


@pytest.mark.integration
def test_native_headless_save_and_reopen_on_another_worker(tmp_path, monkeypatch):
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
        def request(worker, endpoint, *, body=None, params=None, allow_error=False):
            url = urls[worker] + endpoint
            if params:
                url += "?" + urllib.parse.urlencode(params)
            data = None if body is None else json.dumps(body).encode()
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as response:
                result = json.load(response)
            assert isinstance(result, dict), (endpoint, result)
            if not allow_error:
                assert "error" not in result, (endpoint, result)
                assert result.get("success") is not False, (endpoint, result)
            return result

        created = request(0, "/create_project", body={"name": "lifecycle", "parentDir": str(projects)})
        assert created["success"] is True
        request(0, "/import_file", body={
            "file_path": str(fixture), "project_folder": "/",
            "language": "x86:LE:64:default", "compiler_spec": "gcc", "auto_analyze": False,
        })
        selected = {"program": "fixture.bin"}
        catalog = request(0, "/list_analyzers", params=selected)
        assert catalog["count"] == len(catalog["analyzers"]) > 0
        analyzer = catalog["analyzers"][0]
        expected = not analyzer["enabled"]
        rejected = request(0, "/configure_analyzer", body={
            **selected, "name": "Fixture unknown analyzer", "enabled": False,
        }, allow_error=True)
        assert "error" in rejected
        configured = request(0, "/configure_analyzer", body={
            **selected, "name": analyzer["name"], "enabled": expected,
        })
        assert configured["success"] is True
        request(0, "/set_comment", body={
            **selected, "address": "0x0", "comment": "lifecycle persisted marker", "type": "plate",
        })
        closed = request(0, "/close_program", body={"name": "fixture.bin", "save": True})
        assert closed["closed_count"] == 1
        request(0, "/close_project", body={})
        request(1, "/open_project", body={"path": created["project_path"]})
        request(1, "/open_program", params={"path": "/fixture.bin", "auto_analyze": "false"})
        result = request(1, "/get_comment", params={**selected, "address": "0x0"})
        assert "lifecycle persisted marker" in json.dumps(result)
        catalog = request(1, "/list_analyzers", params=selected)
        matches = [item for item in catalog["analyzers"] if item["name"] == analyzer["name"]]
        assert len(matches) == 1 and matches[0]["enabled"] == expected
        request(1, "/close_program", body={"name": "fixture.bin", "save": True})
        request(1, "/close_project", body={})
        print("PASS: native save, lock release, reopen, comment and analyzer settings persisted")
    except Exception:
        for i, log in enumerate(logs):
            log.flush()
            log.seek(0)
            print("worker", i, "log tail:", log.read()[-3000:])
        raise
    finally:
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
