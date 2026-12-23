"""Plan a Windsurf Dev release and package the Devin Local hooks for macOS."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import release


DEV_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-dev\.[1-9][0-9]*")
MACOS = Path("managed/macos")
LAUNCHER = MACOS / "trustguard-hook.sh"
HOOKS = MACOS / "hooks.json"


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def plan(manual: bool) -> None:
    # A stable merge may already have been tagged by the Release workflow.
    tags = git("tag", "--points-at", "HEAD").splitlines()
    if not manual and any(re.fullmatch(r"v\d+\.\d+\.\d+", tag) for tag in tags):
        return
    stable = subprocess.check_output([sys.executable, "scripts/release.py", "plan"], text=True)
    fields = dict(line.split("=", 1) for line in stable.splitlines())
    if fields["mode"] == "publish":
        return
    base = fields["version"]
    if fields["mode"] != "prepare" or not re.fullmatch(r"\d+\.\d+\.\d+", base):
        raise SystemExit("unexpected stable release plan")
    prefix = f"v{base}-dev."
    tags = git("tag", "--list", prefix + "*").splitlines()
    numbers = [int(tag[len(prefix):]) for tag in tags if DEV_VERSION.fullmatch(tag[1:])]

    # Keep one exact Go pin across both channels.
    workflow = Path(".github/workflows/release.yml").read_text()
    pins = re.findall(r"""^  GO_VERSION: ['"]?([0-9]+\.[0-9]+\.[0-9]+)['"]?$""", workflow, re.M)
    if len(pins) != 1:
        raise SystemExit("expected one exact GO_VERSION in the stable release workflow")
    print(f"go_version={pins[0]}")
    print(f"version={base}-dev.{max(numbers, default=0) + 1}")


def prepare(version: str) -> None:
    if not DEV_VERSION.fullmatch(version):
        raise SystemExit("expected a Dev version")
    release.set_version(version)
    # Use the same POSIX installer as a real client, with an empty scratch
    # config. Replace only the command so the pilot never resolves a PATH binary.
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        subprocess.run([
            "go", "run", "-buildvcs=false", "./cli", "install", "--quiet",
            "--host", "devin", "--hooks-dir", str(MACOS.resolve()),
            "--devin-config", str(config),
        ], check=True)
        hooks = json.loads(config.read_text())["hooks"]
    root = Path("/Library/Application Support/TrustGuard/windsurf-dev/releases")
    for groups in hooks.values():
        for group in groups:
            for handler in group["hooks"]:
                if handler["type"] != "command" or handler["command"] != f'bash "{LAUNCHER.resolve()}"':
                    raise SystemExit("review the changed Devin hook command before packaging it")
                handler["command"] = f'/bin/sh "{root / version / LAUNCHER.name}"'
    HOOKS.write_text(json.dumps(hooks, indent=2) + "\n")


def package() -> None:
    version = release.read_versions()[release.MAIN_GO]
    if not DEV_VERSION.fullmatch(version):
        raise SystemExit("expected a Dev version")
    release.verify(version)
    paths = (str(HOOKS), str(LAUNCHER), "LICENSE")
    git("diff", "--quiet", "HEAD", "--", *paths, "cli", "hooks")
    dist = Path("dist")
    prefix = f"trustguard-windsurf_{version}_"
    expected = {prefix + suffix for suffix in release.PLATFORMS.values()}
    if {p.name for p in dist.iterdir()} != expected | {"SHA256SUMS"}:
        raise SystemExit("expected only the six platform binaries and SHA256SUMS")
    archive = dist / (prefix + "plugin.tar.gz")
    git("archive", "--format=tar.gz", "-o", str(archive), "HEAD", "--", *paths)
    build = dist / (prefix + "build.json")
    provenance = {"version": version, "source": git("rev-parse", "HEAD^"), "commit": git("rev-parse", "HEAD")}
    build.write_text(json.dumps(provenance, indent=2) + "\n")
    with (dist / "SHA256SUMS").open("a") as sums:
        for path in (archive, build):
            print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep="  ", file=sums)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan").add_argument("event", choices=["push", "workflow_dispatch"])
    commands.add_parser("prepare").add_argument("version")
    commands.add_parser("package")
    args = parser.parse_args()
    if args.command == "plan":
        plan(args.event == "workflow_dispatch")
    elif args.command == "prepare":
        prepare(args.version)
    else:
        package()
