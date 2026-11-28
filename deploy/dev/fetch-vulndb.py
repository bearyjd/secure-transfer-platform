"""Fetch a snapshot of the Go vulnerability database, within fixed bounds.

Run while the toolchain image is built:

    python3 -I fetch-vulndb.py URL DEST

Fails, and leaves nothing behind in DEST, if the server redirects (no
request is made to the redirect target), the download is larger than
MAX_DOWNLOAD bytes, the archive's tail holds other than exactly one
end-of-central-directory signature, its comment does not end the file
exactly, its central directory does not end exactly where the record
starts, the record declares more than MAX_ENTRIES entries or a central
directory larger than its entry count allows (all checked before the
archive is parsed), an entry uses a compression method other than stored
or deflated, a stored entry's compressed and expanded sizes differ, an
entry expands to other than its declared size, any entry or the whole
expands past MAX_ENTRY or MAX_EXPANDED bytes, an entry name contains a NUL
byte or is not a plain relative path, or the database index is larger than
MAX_INDEX bytes, missing, malformed or holds a duplicate key.

On success DEST/SNAPSHOT records what was fetched, as key=value lines:
source, fetched_at, fetched_at_unix, db_modified and zip_sha256. The
Makefile reads fetched_at_unix to reject a snapshot that is too old.
"""

import calendar
import hashlib
import json
import os
import shutil
import ssl
import struct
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


class RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """Fail on any redirect, before a request is made to its target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fail(f"refusing redirect ({code}) from {req.full_url} to {newurl}")


def download(url, out):
    if not url.startswith("https://"):
        fail("refusing non-https source " + url)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), RefuseRedirect())
    digest = hashlib.sha256()
    total = 0
    with opener.open(url, timeout=TIMEOUT) as resp:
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


EOCD = b"PK\x05\x06"
EOCD_SIZE = 22
ZIP64_LOCATOR = b"PK\x06\x07"
MAX_COMMENT = 0xFFFF
CD_SIGNATURE = b"PK\x01\x02"
CD_HEADER_SIZE = 46  # fixed part of a central directory header
MAX_CD_HEADER = CD_HEADER_SIZE + 1024  # with name, extra field and comment
METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)


def central_directory_entries(archive):
    """Return the raw entry names, after bounding the central directory.

    Read before ZipFile parses the central directory, so an archive that
    declares too many entries, or a central directory too large for its
    entry count, is refused without building a list of them.
    Refuses multi-disk and ZIP64 archives, more than one record signature
    in the searched tail, any trailing data after the record's comment, and
    any gap between the central directory and the record.
    """
    size = os.path.getsize(archive)
    if size < EOCD_SIZE:
        fail("archive is too short to be a zip file")
    with open(archive, "rb") as f:
        tail_len = min(size, EOCD_SIZE + MAX_COMMENT)
        f.seek(size - tail_len)
        tail = f.read(tail_len)
    # Exactly one signature may appear in the searched tail, so this check
    # and ZipFile cannot pick different records.
    count = tail.count(EOCD)
    if count != 1:
        fail(f"archive has {count} end-of-central-directory signatures in its tail, want exactly 1")
    pos = tail.find(EOCD)
    if pos + EOCD_SIZE > len(tail):
        fail("end-of-central-directory record is truncated")
    (comment_len,) = struct.unpack_from("<H", tail, pos + 20)
    if pos + EOCD_SIZE + comment_len != len(tail):
        fail("end-of-central-directory comment does not end the archive exactly")
    eocd_at = size - tail_len + pos
    disk, cd_disk, disk_entries, entries, cd_size, cd_offset = struct.unpack_from("<HHHHII", tail, pos + 4)
    if disk != 0 or cd_disk != 0 or disk_entries != entries:
        fail("multi-disk archives are not accepted")
    if entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        fail("ZIP64 archives are not accepted")
    if pos >= 20 and tail[pos - 20 : pos - 16] == ZIP64_LOCATOR:
        fail("ZIP64 archives are not accepted")
    if entries > MAX_ENTRIES:
        fail(f"archive declares {entries} entries, limit {MAX_ENTRIES}")
    if cd_size < entries * CD_HEADER_SIZE or cd_size > entries * MAX_CD_HEADER:
        fail(f"central directory is {cd_size} bytes, not plausible for {entries} entries")
    if cd_offset + cd_size != eocd_at:
        fail("central directory does not end exactly at the end-of-central-directory record")
    with open(archive, "rb") as f:
        f.seek(cd_offset)
        cd = f.read(cd_size)
    return central_directory_names(cd, entries)


def central_directory_names(cd, entries):
    """Walk the central directory headers and return each raw entry name.

    Fails unless the directory holds exactly `entries` well-formed headers,
    each no larger than MAX_CD_HEADER, that fill it exactly, and no name
    contains a NUL byte (zipfile would silently truncate it there).
    """
    names = []
    pos = 0
    while pos < len(cd):
        if len(names) >= entries:
            fail("central directory holds more headers than its end record declares")
        if pos + CD_HEADER_SIZE > len(cd) or cd[pos : pos + 4] != CD_SIGNATURE:
            fail(f"malformed central directory header at offset {pos}")
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", cd, pos + 28)
        header = CD_HEADER_SIZE + name_len + extra_len + comment_len
        if header > MAX_CD_HEADER or pos + header > len(cd):
            fail(f"oversized central directory header at offset {pos}")
        name = cd[pos + CD_HEADER_SIZE : pos + CD_HEADER_SIZE + name_len]
        if b"\x00" in name:
            fail("entry name contains a NUL byte: " + repr(name))
        names.append(name)
        pos += header
    if len(names) != entries:
        fail(f"central directory holds {len(names)} headers, its end record declares {entries}")
    return names


def extract(archive, dest):
    names = central_directory_entries(archive)
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) != len(names):
            fail(f"archive holds {len(infos)} entries, its end record declares {len(names)}")
        declared = 0
        for info in infos:
            if info.filename != info.orig_filename or "\x00" in info.orig_filename:
                fail("entry name " + repr(info.orig_filename) + " is altered when parsed")
            if not safe_name(info.filename):
                fail("unsafe entry name " + repr(info.filename))
            if info.compress_type not in METHODS:
                fail(f"entry {info.filename} uses compression method {info.compress_type}; only stored and deflated are accepted")
            if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
                fail(f"stored entry {info.filename} has compressed size {info.compress_size}, expanded size {info.file_size}")
            if info.flag_bits & 0x1:
                fail(f"entry {info.filename} is encrypted")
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
            if entry != info.file_size:
                fail(f"entry {info.filename} expanded to {entry} bytes, declares {info.file_size}")


MAX_INDEX = 1 << 16  # bytes for index/db.json
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def reject_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def unique_keys(pairs):
    """Build a JSON object, rejecting a key that appears twice (at any level)."""
    doc = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError(f"duplicate key {key!r}")
        doc[key] = value
    return doc


def db_modified(dest):
    try:
        with open(os.path.join(dest, "index", "db.json"), "rb") as f:
            raw = f.read(MAX_INDEX + 1)
        if len(raw) > MAX_INDEX:
            fail(f"index/db.json is larger than {MAX_INDEX} bytes")
        # json.loads rejects trailing data after the one top-level value.
        doc = json.loads(raw.decode("utf-8"), parse_constant=reject_constant, object_pairs_hook=unique_keys)
        modified = doc["modified"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        fail(f"index/db.json missing or malformed: {e}")
    if not isinstance(modified, str):
        fail("index/db.json: modified is not a string")
    try:
        parsed = time.strptime(modified, TIME_FORMAT)
    except ValueError:
        fail(f"index/db.json: modified {modified!r} is not a UTC time")
    # strptime accepts seconds 60 and 61; only an exact round trip is valid.
    if time.strftime(TIME_FORMAT, time.gmtime(calendar.timegm(parsed))) != modified:
        fail(f"index/db.json: modified {modified!r} is not a valid UTC time")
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
