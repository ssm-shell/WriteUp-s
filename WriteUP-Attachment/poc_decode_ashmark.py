#!/usr/bin/env python3
"""
poc_decode_ashmark.py — извлечение скрытого сообщения из ashmark.exe (v1.2.0).

В trojan-версии утилиты SHA-256 (репозиторий c1nderhex/ashmark) в секции .rodata
лежит XOR-блок, который раскодируется веткой `--version` (проверка FNV-хэша).
Ключ XOR — 0xa5a5 на UTF-16LE слово. Блок начинается со смещения 0x20 в .rodata,
длина 123 слова (246 байт). Сообщение указывает, где лежит исходный архив.

Запуск:  python3 poc_decode_ashmark.py ashmark.exe
Зависимости: только стандартная библиотека.
"""
import struct
import sys


def sections(data):
    """Минимальный разбор PE: список (name, vaddr, vsize, rawptr, rawsize)."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", "not a PE"
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    off = e_lfanew + 24 + opt_size
    out = []
    for i in range(nsec):
        s = off + i * 40
        name = data[s:s + 8].rstrip(b"\x00").decode()
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, s + 8)
        out.append((name, vaddr, vsize, rawptr, rawsize))
    return out


def decode(path):
    data = open(path, "rb").read()
    rodata = None
    for name, vaddr, vsize, rawptr, rawsize in sections(data):
        if name == ".rodata":
            rodata = data[rawptr:rawptr + vsize]
            break
    if rodata is None:
        sys.exit("[-] .rodata not found")
    # XOR-блок: 123 UTF-16LE слова со смещения 0x20, ключ 0xa5a5
    words = struct.unpack_from("<123H", rodata, 0x20)
    msg = "".join(chr(w ^ 0xA5A5) for w in words)
    return msg.rstrip("\x00")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} ashmark.exe")
    msg = decode(sys.argv[1])
    print(msg)
