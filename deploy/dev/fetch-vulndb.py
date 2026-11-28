"""Fetch a snapshot of the Go vulnerability database, within fixed bounds.

Run while the toolchain image is built:

    python3 -I fetch-vulndb.py URL DEST

Fails, and leaves nothing behind in DEST, if the download is larger than
MAX_DOWNLOAD bytes, the archive has more than MAX_ENTRIES entries, any entry
or the whole expands past MAX_ENTRY or MAX_EXPANDED bytes, an entry name is
not a plain relative path, or the database index is missing or malformed.

On success DEST/SNAPSHOT records what was fetched, as key=value lines:
source, fetched_at, fetched_at_unix, db_modified and zip_sha256. The
Makefile reads fetched_at_unix to reject a snapshot that is too old.
"""

import hashlib
import json
import os
import shutil
import ssl
import sys
import tempfile
import time
import urllib.request
import zipfile

MAX_DOWNLOAD = 64 << 20  # bytes; the archive was about 3.6 MiB in 2026-11
MAX_ENTRIES = 50_000  # about 4,900 in 2026-11
MAX_ENTRY = 16 << 20  # bytes, expanded, for any one entry
MAX_EXPANDED = 256 << 20  # bytes, expanded, for the whole archive; about 7.4 MiB in 2026-11
TIMEOUT = 60  # seconds per network operation
CHUNK = 1 << 16


def fail(msg):
    sys.exit("fetch-vulndb: " + msg)


def download(url, out):
    if not url.startswith("https://"):
        fail("refusing non-https source " + url)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    digest = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(url, timeout=TIMEOUT, context=ctx) as resp:
        if resp.geturl() != url:
            fail("redirected to " + resp.geturl())
        length = resp.headers.get("Content-Length")
        if length is not None and int(length) > MAX_DOWNLOAD:
            fail(f"download is {length} bytes, limit {MAX_DOWNLOAD}")
        while True:
            chunk = resp.read(CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DOWNLOAD:
                fail(f"download exceeds {MAX_DOWNLOAD} bytes")
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest()


def safe_name(name):
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    return all(part not in ("", ".", "..") for part in name.rstrip("/").split("/"))


def extract(archive, dest):
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            fail(f"archive has {len(infos)} entries, limit {MAX_ENTRIES}")
        declared = 0
        for info in infos:
            if not safe_name(info.filename):
                fail("unsafe entry name " + repr(info.filename))
            mode = (info.external_attr >> 16) & 0o170000
            if mode not in (0, 0o100000, 0o040000):
                fail("entry is not a plain file or directory: " + info.filename)
            if info.file_size > MAX_ENTRY:
                fail(f"entry {info.filename} declares {info.file_size} bytes, limit {MAX_ENTRY}")
            declared += info.file_size
            if declared > MAX_EXPANDED:
                fail(f"archive declares more than {MAX_EXPANDED} bytes expanded")
        # Declared sizes can lie; count the bytes actually written as well.
        written = 0
        for info in infos:
            path = os.path.join(dest, info.filename)
            if info.is_dir():
                os.makedirs(path, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            entry = 0
            with zf.open(info) as src, open(path, "xb") as dst:
                while True:
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    entry += len(chunk)
                    written += len(chunk)
                    if entry > MAX_ENTRY:
                        fail(f"entry {info.filename} expands past {MAX_ENTRY} bytes")
                    if written > MAX_EXPANDED:
                        fail(f"archive expands past {MAX_EXPANDED} bytes")
                    dst.write(chunk)


def db_modified(dest):
    try:
        with open(os.path.join(dest, "index", "db.json"), "rb") as f:
            modified = json.loads(f.read(1 << 16))["modified"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        fail(f"index/db.json missing or malformed: {e}")
    if not isinstance(modified, str):
        fail("index/db.json: modified is not a string")
    time.strptime(modified, "%Y-%m-%dT%H:%M:%SZ")
    return modified


def main():
    if len(sys.argv) != 3:
        fail("usage: fetch-vulndb.py URL DEST")
    url, dest = sys.argv[1], sys.argv[2]
    if os.path.exists(dest):
        fail(dest + " already exists")
    work = tempfile.mkdtemp(prefix="vulndb-")
    try:
        archive = os.path.join(work, "vulndb.zip")
        with open(archive, "xb") as out:
            zip_sha256 = download(url, out)
        tree = os.path.join(work, "tree")
        os.mkdir(tree)
        extract(archive, tree)
        modified = db_modified(tree)
        now = int(time.time())
        with open(os.path.join(tree, "SNAPSHOT"), "x") as f:
            f.write(f"source={url}\n")
            f.write(f"fetched_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now))}\n")
            f.write(f"fetched_at_unix={now}\n")
            f.write(f"db_modified={modified}\n")
            f.write(f"zip_sha256={zip_sha256}\n")
        shutil.move(tree, dest)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
