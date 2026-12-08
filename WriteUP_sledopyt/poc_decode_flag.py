#!/usr/bin/env python3
"""Статически восстановить флаг из tracker.zip без запуска вложенного ELF.

Chat ID 1881 прочитан с найденной миниатюры. Пароль ZIP берётся из сообщения
Telegram; вложение извлекается из email.eml. Зависимости: стандартная библиотека.

Запуск: python poc_decode_flag.py tracker.zip
"""

import argparse
import email
import io
import re
import struct
import zipfile


MASK = 0xFFFFFFFF


def rol32(value, count):
    count &= 31
    return ((value << count) | (value >> (32 - count))) & MASK


def xorshift32(value):
    value ^= (value << 13) & MASK
    value ^= value >> 17
    value ^= (value << 5) & MASK
    return value & MASK


def elf_section(elf, wanted):
    """Найти секцию ELF64 little-endian по имени, без сторонних библиотек."""
    if elf[:4] != b"\x7fELF" or elf[4:6] != b"\x02\x01":
        raise ValueError("expected 64-bit little-endian ELF")
    shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x3A)
    if shentsize < 64 or shstrndx >= shnum:
        raise ValueError("invalid ELF section table")

    def header(index):
        return struct.unpack_from("<IIQQQQIIQQ", elf, shoff + index * shentsize)

    names_header = header(shstrndx)
    names = elf[names_header[4]:names_header[4] + names_header[5]]
    for index in range(shnum):
        section = header(index)
        name_offset = section[0]
        if name_offset >= len(names):
            continue
        end = names.find(b"\x00", name_offset)
        if end < 0:
            continue
        if names[name_offset:end] == wanted.encode("ascii"):
            return elf[section[4]:section[4] + section[5]]
    raise ValueError(f"ELF section {wanted} not found")


def decode_elf(elf):
    rodata = elf_section(elf, ".rodata")
    if rodata[4:12] != b"CODEBY{\x00":
        raise ValueError("unexpected ELF .rodata layout")
    ciphertext = rodata[0x20:0x20 + 0x23]  # 35 bytes, .rodata file offset 0x2020
    if len(ciphertext) != 0x23:
        raise ValueError("incomplete ciphertext")

    # .text: xorshift32 заполняет таблицу, затем Fisher-Yates её перемешивает.
    state = 0xEF7C377B
    table = []
    for _ in range(256):
        state = xorshift32(state)
        table.append(state & 0xFF)
    for index in range(255, 0, -1):
        state = xorshift32(state)
        swap = state % (index + 1)
        table[index], table[swap] = table[swap], table[index]

    # Воспроизводим 35 итераций декодера из .text, сохраняя арифметику uint32.
    a, b = 0x2286124B, 0x3CD442A5
    plaintext = bytearray()
    for index, value in enumerate(ciphertext):
        for step in range(8):
            x = table[(b + step) & 0xFF] ^ a
            x = (rol32(x, step + 5) + b) & MASK
            b = x ^ (x >> 3)
            x = rol32((x + step - 0x61C88647) & MASK, step + 7)
            a = (3 * (x ^ a)) & MASK
        mix = b ^ a ^ table[(a + index) & 0xFF]
        char = (value ^ mix ^ table[(mix + index) & 0xFF]) & 0xFF
        plaintext.append(char)
        a = (a + (char ^ 0x7F4A7C15)) & MASK
        b ^= (((char ^ 0x811C9DC5) * 0x1000193) + index) & MASK

    flag = plaintext.decode("ascii")
    if not (flag.startswith("CODEBY{") and flag.endswith("}")):
        raise ValueError("decoded value has unexpected flag format")
    return flag


def solve(path, chat_id):
    with zipfile.ZipFile(path) as archive:
        message = archive.read(f"telegram_cache/msg_{chat_id}.dat")
        password_match = re.search(rb"^Password: ([^\r\n]+)$", message, re.MULTILINE)
        if password_match is None:
            raise ValueError("Telegram message does not contain a password")
        password = password_match.group(1)
        mail = email.message_from_bytes(archive.read("email.eml"))

    attachment = next(
        (part.get_payload(decode=True) for part in mail.walk()
         if part.get_filename() == "vault.zip"),
        None,
    )
    if attachment is None:
        raise ValueError("vault.zip attachment not found")
    with zipfile.ZipFile(io.BytesIO(attachment)) as vault:
        elf = vault.read("flag.enc", pwd=password)
    return decode_elf(elf)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", help="path to tracker.zip")
    parser.add_argument("--chat-id", type=int, default=1881,
                        help="Chat ID read from the recovered PNG (default: 1881)")
    args = parser.parse_args()
    print(solve(args.archive, args.chat_id))
