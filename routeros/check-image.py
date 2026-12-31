"""Validate a single local RouterOS Docker archive without extracting it."""

import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath


def check(path, role, digest, version, revision):
    if role not in ("client", "server"):
        raise ValueError("unknown role")
    with tarfile.open(path, "r:*") as archive:

        def read(name):
            stream = archive.extractfile(name)
            if stream is None:
                raise ValueError(f"missing file {name}")
            data = stream.read()
            if name.startswith("blobs/sha256/"):
                assert hashlib.sha256(data).hexdigest() == name.split("/")[-1]
            return data

        (manifest,) = json.loads(read("manifest.json"))
        config = json.loads(read(manifest["Config"]))
        assert (config["os"], config["architecture"]) == ("linux", "arm64")
        meta = config["config"]
        assert meta.get("Entrypoint") == ["/usr/local/bin/alpha-start", role], (
            "role entrypoint"
        )
        labels = meta["Labels"]
        assert labels["org.opencontainers.image.revision"] == revision
        assert labels["org.opencontainers.image.version"] == version
        assert meta["WorkingDir"] == "/etc/alpha"
        assert not meta.get("Cmd")
        match = re.compile(
            r"([^/]+\.(?:toml|key|pqkey|psk|pem|p12|pfx)|id_rsa|\.env)$", re.IGNORECASE
        )
        wanted = {
            "usr/local/bin/alpha",
            "usr/local/bin/alpha-start",
            "sbin/ip",
            "bin/busybox",
        }
        seen = set()
        assert len(config["rootfs"]["diff_ids"]) == len(manifest["Layers"])
        for name in manifest["Layers"]:
            with tarfile.open(fileobj=io.BytesIO(read(name)), mode="r:*") as layer:
                for item in layer:
                    file = PurePosixPath(item.name)
                    assert not file.is_absolute() and ".." not in file.parts
                    ca_links = {
                        "etc/ssl/cert.pem": "certs/ca-certificates.crt",
                        "etc/ssl1.1/cert.pem": "/etc/ssl/cert.pem",
                    }
                    if str(file) in ca_links:
                        assert item.issym() and item.linkname == ca_links[str(file)]
                    else:
                        assert not match.fullmatch(file.name), file
                    if item.isfile():
                        content = layer.extractfile(item).read()
                        assert not re.search(
                            rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\r\n]+[a-zA-Z0-9+/]{25}",
                            content,
                        )
                        assert not re.search(
                            rb"(?m)^\s*private_key(_file)?\s*=\s*[\"']", content
                        )
                    assert not str(file).startswith(("etc/alpha/", "root/.ssh/"))
                    if str(file) not in wanted:
                        continue
                    assert str(file) not in seen, file
                    assert item.isfile() and (item.mode & 0o111) != 0, file
                    if str(file) == "usr/local/bin/alpha":
                        binary = layer.extractfile(item).read()
                        assert (
                            binary[:6] == b"\x7fELF\x02\x01"
                            and binary[18:20] == b"\xb7\x00"
                        )
                        assert hashlib.sha256(binary).hexdigest() == digest
                    seen.add(str(file))
        assert wanted == seen, wanted - seen
        print(
            f"{role}: linux/arm64 verified, {len(manifest['Layers'])} layers, no profiles or private keys"
        )
        print(f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("do not disable assertions")
    check(Path(sys.argv[1]), *sys.argv[2:])
