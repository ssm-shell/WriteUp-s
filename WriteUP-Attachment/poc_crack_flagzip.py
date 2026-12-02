#!/usr/bin/env python3
"""
poc_crack_flagzip.py — взлом AES-256 WinZip архива flag.zip координатами.

Пароль — геолокация поселения Ботай в формате `xx.xxxxx,yy.yyyyy`.
Известно: широта 53.2xxxxx, долгота 67.6xxxxx (Северный Казахстан,
Айыртауский район, с. Никольское). Пространство 10^4 x 10^4 = 10^8 —
перебирается GPU-маской hashcat (mode 13600, WinZip) за ~40 секунд.

Шаги:
  1. снять хэш zip2john (или встроенный экстрактор $zip2$);
  2. hashcat -m 13600 -a 3 -O <hash> "53.2?d?d?d?d,67.6?d?d?d?d";
  3. извлечь flag.txt найденным паролем.

Запуск:
  python3 poc_crack_flagzip.py flag.zip \
      --hashcat "C:/!KTM/ProgramKTM/!hashcat-6.2.6/hashcat.exe"

Зависимости: hashcat (GPU), pyzipper (для финального извлечения, опционально).
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile


def zip2john_core(path):
    """Встроенный аналог zip2john для WinZip AES: собрать $zip2$-строку."""
    data = open(path, "rb").read()
    assert data[:4] == b"PK\x03\x04", "not a zip"
    nlen = struct.unpack_from("<H", data, 26)[0]
    elen = struct.unpack_from("<H", data, 28)[0]
    extra = data[30 + nlen:30 + nlen + elen]
    comp_start = 30 + nlen + elen
    i = 0
    aes = None
    while i < len(extra) - 4:
        hid, hsz = struct.unpack_from("<HH", extra, i)
        if hid == 0x9901:
            aes = extra[i + 4:i + 4 + hsz]
        i += 4 + hsz
    if aes is None:
        sys.exit("[-] not a WinZip AES archive")
    strength = aes[4]                 # 1/2/3 = AES-128/192/256
    saltlen = {1: 8, 2: 12, 3: 16}[strength]
    comp_size = struct.unpack_from("<I", data, 18)[0]
    comp = data[comp_start:comp_start + comp_size]
    salt = comp[:saltlen]
    verif = comp[saltlen:saltlen + 2]
    hmac = comp[-10:]
    enc = comp[saltlen + 2:-10]
    # полный формат zip2john: *0*3*0*salt*verif*datalen*enc*hmac*
    return (f"$zip2$*0*3*0*{salt.hex()}*{verif.hex()}"
            f"*{len(enc):x}*{enc.hex()}*{hmac.hex()}*$/zip2$")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zip")
    ap.add_argument("--hashcat", default="hashcat")
    ap.add_argument("--mask", default="53.2?d?d?d?d,67.6?d?d?d?d")
    ap.add_argument("--zip2john", default=None,
                    help="путь к zip2john.exe (если есть, иначе встроенный экстрактор)")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="flagzip_")
    hashfile = os.path.join(work, "flag.hash")

    if args.zip2john:
        out = subprocess.run([args.zip2john, args.zip],
                             capture_output=True, text=True).stdout
        core = re.search(r"\$zip2\$.*\$/zip2\$", out).group(0)
    else:
        core = zip2john_core(args.zip)
    open(hashfile, "w").write(core + "\n")
    print("[*] hash:", core)

    # hashcat должен запускаться из своей директории (OpenCL kernels)
    hc_dir = os.path.dirname(os.path.abspath(args.hashcat))
    hc_exe = os.path.basename(args.hashcat)
    res = os.path.join(work, "res.txt")
    cmd = [os.path.join(hc_dir, hc_exe), "-m", "13600", "-a", "3", "-O",
           hashfile, args.mask, "--potfile-disable", "-o", res]
    print("[*] run:", " ".join(cmd))
    subprocess.run(cmd, cwd=hc_dir)

    if os.path.exists(res):
        line = open(res).read().strip()
        pw = line.split(":")[-1]
        print("[+] PASSWORD:", pw)
        try:
            import pyzipper
            zf = pyzipper.AESZipFile(args.zip)
            data = zf.read(zf.namelist()[0], pwd=pw.encode())
            print("[+] FLAG:", data.decode("utf-8", "replace"))
        except ImportError:
            print("[i] поставьте pyzipper или распакуйте 7z: 7z e -p%s %s" % (pw, args.zip))
    else:
        sys.exit("[-] not cracked")


if __name__ == "__main__":
    main()
