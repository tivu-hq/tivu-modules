#!/usr/bin/env python3
"""Show that the built packages work when installed, outside this repository.

    python3 scripts/smoke_wheels.py            # builds both packages
    python3 scripts/smoke_wheels.py dist       # takes what is in dist/, builds the rest

The second form is for a release: it installs the very files that will be published.
Needs uv. The only network use is the package index.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PACKAGES = ("tivu-auth", "tivu-users")
EMAIL, PASSWORD = "ada@example.com", "correct horse battery"  # as in smoke_wheels_app.py


class SmokeError(Exception):
    pass


def check(ok: bool, message: str) -> None:
    if not ok:
        raise SmokeError(message)


def run(*command: str | Path, cwd: Path, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(
        [str(part) for part in command],
        cwd=cwd,
        env=env if env is not None else clean_env(),
        capture_output=True,
        text=True,
        timeout=300,
    )
    shown = " ".join(str(part) for part in command)
    check(done.returncode == 0, f"`{shown}` failed:\n{done.stdout}{done.stderr}".rstrip())
    return done.stdout


def clean_env() -> dict[str, str]:
    """This environment without what would let Python or tivu see the repository."""
    drop = ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "APP_KEY", "APP_ENV")
    return {key: value for key, value in os.environ.items() if key not in drop}


# The built files


def project(package: str) -> dict:
    path = REPO / package.replace("-", "_") / "pyproject.toml"
    return tomllib.loads(path.read_text(encoding="utf-8"))["project"]


def lowest_tivu(package: str) -> str:
    for requirement in project(package)["dependencies"]:
        found = re.fullmatch(r"tivu(\[[^]]*\])?>=([0-9.]+)", requirement)
        if found:
            return found[2]
    raise SmokeError(f"{package} does not declare `tivu>=...`")


def wheel_files(wheel: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(wheel) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def only_wheel(folder: Path, package: str) -> Path | None:
    wheels = list(folder.glob(f"{package.replace('-', '_')}-*.whl"))
    check(len(wheels) <= 1, f"more than one {package} wheel in {folder}")
    return wheels[0] if wheels else None


def build(package: str, dist: Path, work: Path) -> Path:
    """Return the wheel of ``package`` in ``dist``, after checking what is in it."""
    wheel = only_wheel(dist, package)
    if wheel is None:
        run("uv", "build", "-q", "--package", package, "--out-dir", dist, cwd=REPO)
        wheel = only_wheel(dist, package)
    assert wheel is not None
    name = package.replace("-", "_")
    wheel_version = wheel.name.split("-")[1]
    declared = project(package)["version"]
    check(wheel_version == declared, f"{wheel.name}: pyproject.toml says version {declared}")

    files = wheel_files(wheel)
    source = REPO / name
    wanted = {
        f"{name}/{path.relative_to(source).as_posix()}"
        for path in source.rglob("*")
        if path.is_file()
        and not {"tests", "__pycache__"} & set(path.relative_to(source).parts)
        and path.name != "pyproject.toml"
        and not path.name.startswith(".")
    }
    missing = sorted(wanted - set(files))
    check(not missing, f"missing in {wheel.name}: {', '.join(missing)}")

    # The wheel above comes from the source distribution; this one from the folder.
    check((dist / f"{name}-{wheel_version}.tar.gz").exists(), f"no sdist of {package} in {dist}")
    direct = work / "direct"
    run("uv", "build", "-q", "--wheel", "--package", package, "--out-dir", direct, cwd=REPO)
    other = only_wheel(direct, package)
    assert other is not None
    check(wheel_files(other) == files, f"{package}: sdist and source folder give other files")
    return wheel


# The installed packages


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Client:
    def __init__(self, port: int) -> None:
        self.base = f"http://127.0.0.1:{port}"
        self.cookie = ""
        # Never through a proxy of the machine.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(
        self, path: str, body: dict[str, str] | None = None, *, bearer: str = ""
    ) -> tuple[int, str]:
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        elif self.cookie:
            headers["Cookie"] = self.cookie
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + path, data=data, headers=headers)
        try:
            response = self.opener.open(request, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            # By hand: the cookie is Secure and this is http.
            if response.headers["Set-Cookie"]:
                self.cookie = response.headers["Set-Cookie"].split(";")[0]
            return int(response.status or 0), response.read().decode()

    def expect(
        self,
        status: int,
        path: str,
        body: dict[str, str] | None = None,
        *,
        bearer: str = "",
    ) -> str:
        got, text = self.call(path, body, bearer=bearer)
        method = "GET" if body is None else "POST"
        check(got == status, f"{method} {path}: {got} instead of {status}: {text}")
        return text


def use_app(client: Client, packages: tuple[str, ...]) -> None:
    # tivu 0.0.3 answers a visitor with 403, later versions with 401. The modules
    # must answer as the installed tivu does for a route of the app.
    refused, _ = client.call("/api/private")
    check(refused in (401, 403), f"GET /api/private without login: {refused}")
    if "tivu-users" in packages:
        client.expect(refused, "/api/users/")
    if "tivu-auth" not in packages:
        return
    client.expect(401, "/api/auth/me")
    client.expect(401, "/api/auth/login", {"email": EMAIL, "password": "wrong password"})
    client.expect(200, "/api/auth/login", {"email": EMAIL, "password": PASSWORD})
    client.expect(200, "/api/private")
    client.expect(200, "/api/auth/me")
    if "tivu-users" in packages:
        check(EMAIL in client.expect(200, "/api/users/"), "the user is not in /api/users/")
    session = client.cookie
    client.expect(200, "/api/auth/logout", {})
    client.cookie = session  # as someone who kept it
    client.expect(refused, "/api/private")
    client.cookie = ""
    answer = client.expect(
        200, "/api/auth/token", {"email": EMAIL, "password": PASSWORD, "name": "smoke"}
    )
    client.cookie = ""
    client.expect(200, "/api/auth/me", bearer=json.loads(answer)["access_token"])


def serve_and_use(venv: Path, app: Path, env: dict[str, str], packages: tuple[str, ...]) -> None:
    port = free_port()
    log = app / "server.log"
    with log.open("w") as output:
        server = subprocess.Popen(
            [venv / "bin" / "tivu", "serve", "--port", str(port)],
            cwd=app,
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    try:
        client = Client(port)
        deadline = time.monotonic() + 30
        while True:
            check(server.poll() is None, "the server stopped")
            check(time.monotonic() < deadline, "the server did not start in 30 seconds")
            try:
                client.call("/up")
                break
            except OSError:
                time.sleep(0.25)
        use_app(client, packages)
    except (SmokeError, OSError) as error:
        raise SmokeError(f"{error}\nserver log:\n{log.read_text()[-4000:]}") from error
    finally:
        server.kill()
        server.wait()


def tivu_version(python: Path, work: Path) -> str:
    code = "from importlib.metadata import version; print(version('tivu'))"
    return run(python, "-I", "-c", code, cwd=work).strip()


def install_and_run(wheels: dict[str, Path], tivu: str | None, work: Path) -> str:
    """Install ``wheels`` with tivu from PyPI into a new environment and use them.

    Without ``tivu``, the newest version that the wheels allow. Returns the version.
    """
    work.mkdir()
    venv, app = work / "venv", work / "app"
    python = venv / "bin" / "python"
    app.mkdir()
    shutil.copy(REPO / "scripts" / "smoke_wheels_app.py", app / "main.py")
    run("uv", "venv", "-q", venv, cwd=work)
    install = ("uv", "pip", "install", "-q", "--python", python)
    pin = [f"tivu=={tivu}"] if tivu else []
    run(*install, *wheels.values(), *pin, cwd=work)
    env = clean_env()
    run(venv / "bin" / "tivu", "key:generate", cwd=app, env=env)
    env["SMOKE_EXPECTED"] = json.dumps(
        {package: wheel.name.split("-")[1] for package, wheel in wheels.items()}
    )
    # With nothing but what the wheels declare: every file of them must import.
    check_only = "import main; main.check_packages(main.MODULES)"
    run(python, "-c", check_only, cwd=app, env=env)
    # The server is for the app to add, as the README says.
    installed = tivu_version(python, work)
    run(*install, *wheels.values(), f"tivu[server]=={installed}", cwd=work)
    run(python, "main.py", cwd=app, env=env)
    for package in wheels:
        code = f"import {package.replace('-', '_')} as p; print(p.__path__[0])"
        folder = run(python, "-I", "-c", code, cwd=work).strip()
        run(venv / "bin" / "tivu", "doctor", "--root", folder, cwd=work)
    serve_and_use(venv, app, env, tuple(wheels))
    return installed


def smoke(dist: Path, work: Path) -> None:
    wheels: dict[str, Path] = {}
    for package in PACKAGES:
        print(f"smoke: build {package} and check its files", flush=True)
        wheels[package] = build(package, dist, work)
    # Each alone (tivu-auth then with a UserProvider of the app), then together.
    for number, names in enumerate(((PACKAGES[0],), (PACKAGES[1],), PACKAGES)):
        chosen = {name: wheels[name] for name in names}
        lowest = max((lowest_tivu(name) for name in names), key=lambda v: [*map(int, v.split("."))])
        label = " + ".join(names)
        print(f"smoke: {label} with the newest tivu", flush=True)
        newest = install_and_run(chosen, None, work / f"{number}-newest")
        if newest != lowest:
            print(f"smoke: {label} with tivu {lowest}, the lowest declared", flush=True)
            install_and_run(chosen, lowest, work / f"{number}-lowest")
        print(f"smoke: {label} works (tivu {newest}, lowest declared {lowest})", flush=True)


def main() -> int:
    # Stopped as by a CI job: still stop the server and remove the folder.
    def stop(number: int, _: object) -> None:
        signal.signal(number, signal.SIG_IGN)  # a second one would stop the removal
        sys.exit(128 + number)

    signal.signal(signal.SIGTERM, stop)
    with tempfile.TemporaryDirectory(prefix="smoke-wheels-") as temp:
        work = Path(temp).resolve()
        # A copy: a release publishes all of its folder, so build nothing into that.
        dist = work / "dist"
        if len(sys.argv) > 1:
            shutil.copytree(sys.argv[1], dist)
        dist.mkdir(exist_ok=True)
        try:
            check(not work.is_relative_to(REPO), f"{work} is in the repository; set TMPDIR")
            smoke(dist, work)
        except (SmokeError, subprocess.TimeoutExpired) as error:
            print(f"SMOKE FAILED: {error}", file=sys.stderr)
            return 1
    print("smoke: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
