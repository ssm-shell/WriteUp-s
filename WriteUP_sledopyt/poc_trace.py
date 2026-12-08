#!/usr/bin/env python3
"""Trace the browser download to its thumbnail in tracker.zip.

Usage: python poc_trace.py tracker.zip [--preview-out preview.png]
Only Python's standard library is needed.
"""

import argparse
import hashlib
import json
import pathlib
import sqlite3
import tempfile
import zipfile


def read_database(archive, member, temp_dir):
    path = pathlib.Path(temp_dir) / member
    path.write_bytes(archive.read(member))
    return sqlite3.connect(path)


def trace(path, preview_out=None):
    with zipfile.ZipFile(path) as archive, tempfile.TemporaryDirectory() as temp_dir:
        downloads = json.loads(archive.read("downloads.json"))
        if len(downloads) != 1:
            raise ValueError(f"expected one download, got {len(downloads)}")
        pdf_path = downloads[0]["path"]

        history = read_database(archive, "browser_history.sqlite", temp_dir)
        try:
            row = history.execute(
                "SELECT title FROM history WHERE title LIKE ?",
                ("%SHA1(lowercase(full_path))%",),
            ).fetchone()
        finally:
            history.close()
        if row is None or "SHA1(lowercase(full_path))" not in row[0]:
            raise ValueError("thumbnail key rule not found in browser history")

        key = hashlib.sha1(pdf_path.lower().encode("utf-8")).hexdigest()
        cache = read_database(archive, "thumbnail_cache.db", temp_dir)
        try:
            hit = cache.execute(
                "SELECT rowid, filename, data FROM thumbnails WHERE cache_key = ?",
                (key,),
            ).fetchone()
        finally:
            cache.close()
        if hit is None:
            raise ValueError(f"no thumbnail for key {key}")
        rowid, filename, png = hit
        if not png.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("matched thumbnail is not a PNG")

    print(f"PDF path: {pdf_path}")
    print(f"SHA1(lowercase(full_path)): {key}")
    print(f"Thumbnail: rowid={rowid}, filename={filename}, PNG={len(png)} bytes")
    print(f"PNG SHA256: {hashlib.sha256(png).hexdigest()}")
    if preview_out is not None:
        out = pathlib.Path(preview_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(png)
        print(f"Preview saved: {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", help="path to tracker.zip")
    parser.add_argument("--preview-out", help="save the matched PNG here")
    args = parser.parse_args()
    trace(args.archive, args.preview_out)
