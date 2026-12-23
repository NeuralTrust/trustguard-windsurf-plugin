"""Exercise the Dev workflow in disposable repositories without using GitHub."""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


class DevReleaseTest(unittest.TestCase):
    def command(self, *args):
        return subprocess.check_output(args, cwd=self.root, text=True).strip()

    def dev(self, *args):
        return self.command(sys.executable, "-B", "scripts/dev-release.py", *args)

    def stable(self, *args):
        return self.command(sys.executable, "scripts/release.py", *args)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for folder in ("cli", "hooks", "scripts", "managed", ".github/workflows"):
            shutil.copytree(folder, self.root / folder)
        for name in ("go.mod", "LICENSE"):
            shutil.copy(name, self.root)
        self.command("git", "init", "-q")
        self.command("git", "config", "user.name", "test")
        self.command("git", "config", "user.email", "test@example.invalid")
        self.command("git", "config", "commit.gpgsign", "false")
        self.command("git", "config", "tag.gpgsign", "false")
        self.stable("set-version", "1.2.3")
        self.command("git", "add", ".")
        self.command("git", "commit", "-qm", "stable")

    def test_planners(self):
        # The stable release workflow can tag the merge before or after this job.
        self.assertEqual(self.dev("plan", "push"), "")
        self.assertEqual(self.dev("plan", "workflow_dispatch"), "")
        self.command("git", "tag", "-a", "v1.2.3", "-m", "stable")
        self.assertEqual(self.dev("plan", "push"), "")
        manual = self.dev("plan", "workflow_dispatch")
        pin, version = manual.splitlines()
        self.assertIn(f"GO_VERSION: '{pin.split('=')[1]}'", Path(".github/workflows/release.yml").read_text())
        self.assertEqual(version, "version=1.2.4-dev.1")
        self.command("git", "commit", "--allow-empty", "-qm", "feature")
        self.assertEqual(self.dev("plan", "push"), manual)
        for tag in ("v1.2.4-dev.10", "v1.2.4-dev.2", "v1.2.4-dev.invalid", "v1.2.3-dev.99"):
            self.command("git", "tag", tag)
        self.assertEqual(self.dev("plan", "push"), f"{pin}\nversion=1.2.4-dev.11")
        self.assertEqual(self.stable("plan"), "mode=prepare\nversion=1.2.4")

    def test_package(self):
        version = "1.2.4-dev.11"
        prefix = f"trustguard-windsurf_{version}_"
        dist = self.root / "dist"
        dist.mkdir()
        # The existing cross-compile job covers real binaries. Use small fixtures here.
        with (dist / "SHA256SUMS").open("w") as sums:
            for platform in ("darwin", "linux", "windows"):
                for arch in ("amd64", "arm64"):
                    name = prefix + platform + "_" + arch + (".exe" if platform == "windows" else "")
                    data = name.encode()
                    (dist / name).write_bytes(data)
                    print(hashlib.sha256(data).hexdigest(), name, sep="  ", file=sums)
        self.dev("prepare", version)
        self.stable("pin", version)
        self.command("git", "add", "managed/macos/hooks.json")
        self.command("git", "commit", "-qam", "candidate")
        (self.root / "managed/macos/local-only").touch()
        self.dev("package")
        checksums = (dist / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(checksums), 8)
        for line in checksums:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((dist / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(json.loads((dist / (prefix + "build.json")).read_text()), {
            "version": version,
            "source": self.command("git", "rev-parse", "HEAD^"),
            "commit": self.command("git", "rev-parse", "HEAD"),
        })
        with tarfile.open(dist / (prefix + "plugin.tar.gz")) as archive:
            files = {f.name: archive.extractfile(f).read() for f in archive if f.isfile()}
        self.assertEqual(set(files), {"LICENSE", "managed/macos/hooks.json", "managed/macos/trustguard-hook.sh"})
        self.assertEqual(files["managed/macos/trustguard-hook.sh"], Path("managed/macos/trustguard-hook.sh").read_bytes())
        hooks = json.loads(files["managed/macos/hooks.json"])
        self.assertEqual(set(hooks), {"UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"})
        path = f"/Library/Application Support/TrustGuard/windsurf-dev/releases/{version}/trustguard-hook.sh"
        for groups in hooks.values():
            group, = groups
            self.assertEqual(group["matcher"], "")
            handler, = group["hooks"]
            self.assertEqual(handler["type"], "command")
            self.assertEqual(handler["timeout"], 30)
            self.assertEqual(shlex.split(handler["command"]), ["/bin/sh", path])

        # Pinning mistakes must stop signing even when the version still matches.
        pins = self.root / "hooks/trustguard-hook.ps1"
        pins.write_text(pins.read_text().replace("'arm64' = '", "'arm64' = '0"))
        failure = subprocess.run([sys.executable, "-B", "scripts/dev-release.py", "package"],
                                 cwd=self.root, capture_output=True, text=True)
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("arm64 checksum", failure.stderr)

    def test_launcher(self):
        root = self.root / "Application Support/windsurf-dev"
        folder = root / "releases/1.2.4-dev.1"
        folder.mkdir(parents=True)
        launcher = folder / "trustguard-hook.sh"
        shutil.copy("managed/macos/trustguard-hook.sh", launcher)
        binary = folder / "trustguard-windsurf"
        env = dict(os.environ, PATH=f"{self.root}:/usr/bin:/bin", TRUSTGUARD_BROKER="off",
                   TRUSTGUARD_WINDSURF_CONFIG="local", TRUSTGUARD_WINDSURF_SYSTEM_CONFIG="stable")
        other = self.root / binary.name
        other.write_text("#!/bin/sh\nexit 0\n")
        other.chmod(0o755)
        payload = b'{"hook_event_name":"PreToolUse"}\n'

        def run():
            return subprocess.run(["/bin/sh", launcher], env=env, input=payload, capture_output=True)

        config = root / "windsurf.json"
        config.write_text("{}")
        self.assertNotEqual(run().returncode, 0)  # No fallback to PATH.
        binary.write_text("""#!/bin/sh
set -eu
[ "$*" = hook ]
[ "${TRUSTGUARD_BROKER-unset}" = unset ]
[ "$TRUSTGUARD_WINDSURF_CONFIG" = /dev/null ]
[ "$TRUSTGUARD_WINDSURF_SYSTEM_CONFIG" -ef "${0%/*}/../../windsurf.json" ]
cat
echo blocked >&2
exit 2
""")
        binary.chmod(0o755)
        answer = run()
        self.assertEqual((answer.returncode, answer.stdout, answer.stderr), (2, payload, b"blocked\n"))
        config.unlink()
        self.assertIn(b"configuration is missing", run().stderr)


if __name__ == "__main__":
    unittest.main()
