"""Offline tests of the RouterOS image checks, packaging and entry point.

No Docker, network, QEMU or root: small stand-ins replace the external tools.
Run from anywhere: python3 -m unittest discover -s routeros/tests
"""

import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "routeros/check-image.py"
REVISION = "0123456789abcdef0123456789abcdef01234567"
VERSION = re.search(
    r'^\[workspace\.package\][^\[]*?^version *= *"([^"]+)"',
    (ROOT / "Cargo.toml").read_text(),
    re.MULTILINE | re.DOTALL,
).group(1)


def elf(machine=0xB7):
    """A bare little-endian ELF64 header: enough for readelf and the check."""
    head = bytearray(64)
    head[:7] = b"\x7fELF\x02\x01\x01"
    head[16:18] = (2).to_bytes(2, "little")
    head[18:20] = machine.to_bytes(2, "little")
    head[20:24] = (1).to_bytes(4, "little")
    head[52:54] = (64).to_bytes(2, "little")
    return bytes(head)


def tar_bytes(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, (data, mode) in files.items():
            item = tarfile.TarInfo(name)
            if isinstance(data, str):
                item.type, item.linkname = tarfile.SYMTYPE, data
                archive.addfile(item)
                continue
            item.size, item.mode = len(data), mode
            archive.addfile(item, io.BytesIO(data))
    return out.getvalue()


def rootfs(binary):
    return {
        "usr/local/bin/alpha": (binary, 0o755),
        "usr/local/bin/alpha-start": (b"#!/bin/sh\n", 0o755),
        "sbin/ip": (b"ip", 0o755),
        "bin/busybox": (b"busybox", 0o755),
        "etc/ssl/cert.pem": ("certs/ca-certificates.crt", 0o777),
    }


def image(path, role, files, version=VERSION, revision=REVISION, arch="arm64", **meta):
    layer = tar_bytes(files)
    config = json.dumps(
        {
            "os": "linux",
            "architecture": arch,
            "config": {
                "Entrypoint": ["/usr/local/bin/alpha-start", role],
                "WorkingDir": "/etc/alpha",
                "Labels": {
                    "org.opencontainers.image.revision": revision,
                    "org.opencontainers.image.version": version,
                },
                **meta,
            },
            "rootfs": {"diff_ids": [hashlib.sha256(layer).hexdigest()]},
        }
    ).encode()
    blobs = {
        f"blobs/sha256/{hashlib.sha256(data).hexdigest()}": data
        for data in (config, layer)
    }
    config_name, layer_name = blobs
    manifest = json.dumps([{"Config": config_name, "Layers": [layer_name]}]).encode()
    entries = {name: (data, 0o644) for name, data in blobs.items()}
    entries["manifest.json"] = (manifest, 0o644)
    path.write_bytes(tar_bytes(entries))


class Scratch(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()

    def tool(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def run_tool(self, *command, **env):
        path = f"{self.bin}{os.pathsep}{os.environ['PATH']}"
        return subprocess.run(
            [str(part) for part in command],
            cwd=ROOT,
            env={**os.environ, "PATH": path, **env},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )


class CheckImage(Scratch):
    def check(self, role="client", files=None, expect=None, binary=None, **options):
        binary = binary or elf()
        path = self.dir / "image.tar"
        image(path, role, files or rootfs(binary), **options)
        digest = hashlib.sha256(elf()).hexdigest()
        return self.run_tool(
            sys.executable, "-I", CHECK, path, expect or role, digest, VERSION, REVISION
        )

    def test_both_roles_are_accepted(self):
        for role in ("client", "server"):
            result = self.check(role)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"{role}: linux/arm64 verified", result.stdout)

    def test_metadata_must_match(self):
        cases = {
            "swapped role": {"expect": "server"},
            "unknown role": {"role": "router"},
            "architecture": {"arch": "amd64"},
            "stale version": {"version": "0.0.0"},
            "other revision": {"revision": "f" * 40},
            "extra command": {"Cmd": ["sh"]},
        }
        for name, options in cases.items():
            with self.subTest(name):
                self.assertNotEqual(self.check(**options).returncode, 0)

    def test_binary_must_be_the_one_just_built(self):
        self.assertNotEqual(self.check(binary=elf() + b"changed").returncode, 0)
        self.assertNotEqual(self.check(binary=elf(machine=0x3E)).returncode, 0)

    def test_required_programs_must_be_present_and_executable(self):
        for name in ("sbin/ip", "usr/local/bin/alpha-start"):
            with self.subTest(name):
                files = rootfs(elf())
                del files[name]
                self.assertNotEqual(self.check(files=files).returncode, 0)
                files[name] = (b"x", 0o644)
                self.assertNotEqual(self.check(files=files).returncode, 0)

    def test_profiles_and_keys_must_not_be_packed(self):
        # Assembled here so that the test itself never looks like a leaked key.
        pem = b"-----BEGIN " + b"PRIVATE KEY-----\n" + b"A" * 64 + b"\n"
        cases = {
            "etc/alpha/client.conf": b"x",
            "opt/server.toml": b"x",
            "opt/device.pqkey": b"x",
            "root/.ssh/known": b"x",
            "opt/notes": pem,
            "opt/profile": b'private_key_file = "client.key"\n',
            "../escape": b"x",
        }
        for name, data in cases.items():
            with self.subTest(name):
                files = {**rootfs(elf()), name: (data, 0o644)}
                self.assertNotEqual(self.check(files=files).returncode, 0)

    def test_a_damaged_layer_is_rejected(self):
        path = self.dir / "image.tar"
        image(path, "client", rootfs(elf()))
        data = path.read_bytes()
        damaged = data.replace(b"#!/bin/sh\n", b"#!/bin/rc\n")
        self.assertNotEqual(damaged, data)
        path.write_bytes(damaged)
        digest = hashlib.sha256(elf()).hexdigest()
        result = self.run_tool(
            sys.executable, "-I", CHECK, path, "client", digest, VERSION, REVISION
        )
        self.assertNotEqual(result.returncode, 0)


# Stands in for "docker buildx build": packs the context it was given.
DOCKER = """#!{python} -B
import sys
sys.path.insert(0, {tests!r})
from pathlib import Path
from test_images import image, rootfs
args = sys.argv[1:]
value = lambda flag: args[args.index(flag) + 1]
build = dict(a.split("=", 1) for f, a in zip(args, args[1:]) if f == "--build-arg")
context = Path(args[-1])
assert sorted(p.name for p in context.iterdir()) == [
    "Dockerfile", "LICENSE-APACHE", "LICENSE-MIT", "alpha", "start.sh"]
role = {role}
(context.parents[1] / "packed").touch()
image(Path(value("--output").split("dest=")[1]), role,
      rootfs((context / "alpha").read_bytes()), build["VERSION"], build["REVISION"])
"""


class Build(Scratch):
    def build(self, binary=None, reported=VERSION, role='value("--target")', routeros=True):
        source = self.dir / "alpha"
        source.write_bytes(binary or elf())
        tests = str(Path(__file__).parent)
        self.tool(
            "docker", DOCKER.format(python=sys.executable, tests=tests, role=role)
        )
        qemu = self.tool("qemu", f"""#!/bin/sh
shift
case "$*" in
    --version) echo 'alpha {reported}' ;;
    "routeros client --help"|"routeros check-exit --help") exit {0 if routeros else 1} ;;
    *) exit 1 ;;
esac
""")
        self.out = self.dir / "out"
        return self.run_tool(
            "sh",
            "routeros/build.sh",
            source,
            self.out,
            QEMU_AARCH64=str(qemu),
            SOURCE_COMMIT=REVISION,
        )

    def rejected(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.out.exists())
        self.assertEqual(list(self.dir.glob("out.stage.*")), [])

    def test_two_images_and_their_checksums(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        names = sorted(p.name for p in self.out.iterdir())
        self.assertEqual(
            names, ["SHA256SUMS", "alpha-client-arm64.tar", "alpha-server-arm64.tar"]
        )
        for line in (self.out / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split()
            data = (self.out / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_wrong_binaries_are_rejected(self):
        wrong_arch = self.build(binary=elf(machine=0x3E))
        self.rejected(wrong_arch)
        self.assertIn("Expected a static ARM64 binary", wrong_arch.stderr)
        self.rejected(self.build(reported="0.0.0"))
        self.assertFalse((self.dir / "packed").exists(), "stop before Docker")

    def test_a_plain_linux_binary_cannot_be_packaged_as_a_router_client(self):
        self.rejected(self.build(routeros=False))
        self.assertFalse((self.dir / "packed").exists(), "stop before Docker")

    def test_routeros_toolchain_requests_the_client_integration(self):
        sdk = self.dir / "toolchain-aarch64_generic_gcc-test" / "bin"
        sdk.mkdir(parents=True)
        self.tool("cc", "#!/bin/sh\n").rename(sdk / "aarch64-openwrt-linux-musl-gcc")
        self.tool("cargo", '#!/bin/sh\necho "$@"\nexit 42\n')
        result = self.run_tool(
            "sh", "openwrt/compile.sh", self.dir, "routeros", OPENWRT_TOOLCHAIN=self.dir
        )
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertIn("--features routeros", result.stdout)

    def test_an_image_with_the_wrong_role_is_not_published(self):
        self.rejected(self.build(role='"client"'))

    def test_an_existing_directory_is_kept(self):
        out = self.dir / "out"
        out.mkdir()
        (out / "keep").write_text("mine")
        self.assertIn("Use a new output directory", self.build().stderr)
        self.assertEqual([p.name for p in out.iterdir()], ["keep"])


class Start(Scratch):
    """The real script with its three fixed system paths moved to a scratch root."""

    def setUp(self):
        super().setUp()
        self.etc = self.dir / "etc"
        self.sys = self.dir / "sys"
        self.etc.mkdir()
        for family in ("net/ipv4", "net/ipv6/conf/all"):
            (self.sys / family).mkdir(parents=True)
        self.v4 = self.sys / "net/ipv4/ip_forward"
        self.v6 = self.sys / "net/ipv6/conf/all/forwarding"
        self.v4.write_text("0\n")
        self.v6.write_text("0\n")
        self.log = self.dir / "log"
        self.tool("ip", "#!/bin/sh\n")
        self.tool("sleep", "#!/bin/sh\n")
        self.alpha(0)

    def alpha(self, status):
        self.tool(
            "alpha",
            f'#!/bin/sh\necho "$@" >>"{self.log}"\n'
            f'[ "$1" != check-config ] || {{ echo "secret in $2" >&2; exit {status}; }}\n',
        )

    def start(self, *args, tun="/dev/null", **env):
        text = (ROOT / "routeros/start.sh").read_text()
        for old, new in (
            ("/dev/net/tun", tun),
            ("cd /etc/alpha", f"cd {self.etc}"),
            ("/proc/sys", str(self.sys)),
        ):
            self.assertIn(old, text)
            text = text.replace(old, new)
        return self.run_tool("sh", self.tool("start", text), *args, **env)

    def refused(self, message, result):
        self.assertEqual(result.returncode, 1)
        self.assertIn(message, result.stderr)
        started = self.log.exists() and any(
            line.startswith(("up ", "routeros client")) for line in self.log.read_text().splitlines()
        )
        self.assertFalse(started)

    def test_only_the_client_starts_with_exit_checks(self):
        for role, command in (
            ("client", "routeros client"),
            ("server", "up server.toml --interface alpha0"),
        ):
            (self.etc / f"{role}.toml").write_text("x")
            self.log.unlink(missing_ok=True)
            result = self.start(role)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                self.log.read_text().splitlines(),
                [f"check-config {role}.toml", command],
            )

    def test_bad_input_never_starts_the_tunnel(self):
        self.refused("missing /etc/alpha/client.toml", self.start("client"))
        (self.etc / "client.toml").write_text("x")
        self.refused("expected client or server", self.start("router"))
        self.refused("expected client or server", self.start())
        self.refused("unexpected arguments", self.start("client", "sh"))
        missing = str(self.dir / "no-tun")
        self.refused("TUN device unavailable", self.start("client", tun=missing))
        self.refused("ALPHA_FORWARD must be", self.start("client", ALPHA_FORWARD="yes"))

    def test_a_rejected_profile_is_not_quoted_in_the_log(self):
        (self.etc / "client.toml").write_text("x")
        self.alpha(1)
        result = self.start("client")
        self.refused("invalid client.toml", result)
        self.assertNotIn("secret", result.stdout + result.stderr)

    def test_forwarding_follows_the_variable_and_is_off_by_default(self):
        (self.etc / "server.toml").write_text("x")
        cases = {"ipv4": "10", "ipv6": "01", "dual": "11", "off": "00", None: "00"}
        for value, expected in cases.items():
            with self.subTest(value):
                self.v4.write_text("1\n")
                env = {} if value is None else {"ALPHA_FORWARD": value}
                self.assertEqual(self.start("server", **env).returncode, 0)
                got = self.v4.read_text().strip() + self.v6.read_text().strip()
                self.assertEqual(got, expected)
        self.v6.unlink()
        self.assertEqual(self.start("server", ALPHA_FORWARD="ipv4").returncode, 0)
        self.log.unlink()
        self.refused("IP family", self.start("server", ALPHA_FORWARD="dual"))

    def test_a_tentative_ipv6_address_is_waited_for_but_not_forever(self):
        (self.etc / "server.toml").write_text("x")
        count = self.dir / "count"
        line = "2: eth0 inet6 fd00::2/64 scope global tentative "
        self.tool(
            "ip",
            f'#!/bin/sh\necho x >>"{count}"\n'
            f'[ "$(wc -l <"{count}")" -gt 3 ] || echo "{line}"\n',
        )
        self.assertEqual(self.start("server").returncode, 0)
        self.assertEqual(len(count.read_text().splitlines()), 4)
        self.log.unlink()
        self.tool("ip", f'#!/bin/sh\necho "{line}"\n')
        self.refused("still tentative", self.start("server"))


if __name__ == "__main__":
    unittest.main()
