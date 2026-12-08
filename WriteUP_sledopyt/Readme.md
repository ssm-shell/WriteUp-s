# Следопыт — Forensic WriteUp

**Платформа:** Codeby Games  
**Категория:** Forensic  
**Сложность:** Сложный  
**Артефакт:** `tracker.zip` (638 785 байт)  
**Флаг:** `CODEBY{...}` — полное значение намеренно скрыто в тексте и воспроизводится PoC.

> Ниже — проверенный путь от браузерной истории до флага. Оба PoC лежат рядом, работают на исходном `tracker.zip` и используют только стандартную библиотеку Python. Вложенный ELF анализируется статически, без запуска.

---

## Содержание

1. [Архив и артефакты](#1-архив-и-артефакты)
2. [Браузер и путь к PDF](#2-браузер-и-путь-к-pdf)
3. [Кэш миниатюр и Chat ID](#3-кэш-миниатюр-и-chat-id)
4. [Telegram и пароль](#4-telegram-и-пароль)
5. [Письмо и вложенный архив](#5-письмо-и-вложенный-архив)
6. [Статический разбор ELF](#6-статический-разбор-elf)
7. [Полная цепочка](#7-полная-цепочка)
8. [Тупиковые ветки и особенности](#8-тупиковые-ветки-и-особенности)
9. [Инструменты и артефакты](#9-инструменты-и-артефакты)

---

## 1. Архив и артефакты

В `tracker.zip` — 507 записей. Пять файлов лежат в корне, ещё 501 `.dat` относится к кэшу Telegram (плюс запись самого каталога):

~~~text
thumbnail_cache.db       720896 Б
browser_history.sqlite     8192 Б
downloads.json              149 Б
recent_files.lnk             38 Б
email.eml                  3522 Б
telegram_cache/             501 msg_*.dat
~~~

Начинаем с малых метаданных. `downloads.json` и `recent_files.lnk` указывают на один PDF, которого **нет** в архиве. Содержимое `recent_files.lnk` — просто строка пути с переводом строки, а не стандартный бинарный Windows LNK:

~~~text
C:\Users\User\Downloads\note_4831.pdf
~~~

В `browser_history.sqlite` три записи: поисковый запрос про thumbnail cache, внутренняя wiki с формулой ключа и страница «Secure Note». Следующий шаг задаёт именно запись wiki.

---

## 2. Браузер и путь к PDF

`downloads.json` содержит одну загрузку:

~~~json
{
  "date": "2025-03-14T22:11:00Z",
  "filename": "note_4831.pdf",
  "path": "C:/Users/User/Downloads/note_4831.pdf",
  "size": 124
}
~~~

В истории браузера за 50 секунд до неё открыта страница с заголовком:

~~~text
Internal Wiki: Thumbnail Cache Key = SHA1(lowercase(full_path))
~~~

Для поиска миниатюры берём **полный путь точно в том виде, как он записан в JSON**, переводим в нижний регистр и считаем SHA-1:

~~~python
import hashlib

path = "C:/Users/User/Downloads/note_4831.pdf"
key = hashlib.sha1(path.lower().encode("utf-8")).hexdigest()
print(key)
~~~

~~~text
6758d40d50a5ef852f02356c60925aebf7edda2b
~~~

Заменять прямые слеши на обратные нельзя: это даст другой хэш и не найдёт запись.

---

## 3. Кэш миниатюр и Chat ID

`thumbnail_cache.db` — SQLite-база с таблицей `thumbnails(cache_key, filename, data)` и 151 строкой. По вычисленному ключу находится единственная запись:

~~~sql
SELECT rowid, cache_key, filename, length(data)
FROM thumbnails
WHERE cache_key = '6758d40d50a5ef852f02356c60925aebf7edda2b';
~~~

~~~text
151 | 6758d40d50a5ef852f02356c60925aebf7edda2b | cache.bin | 4857
~~~

`data` начинается с сигнатуры PNG. [`poc_trace.py`](poc_trace.py) повторяет поиск и сохраняет картинку:

~~~bash
python poc_trace.py tracker.zip --preview-out scans/preview_1881.png
~~~

![Восстановленная миниатюра с Chat ID 1881](scans/preview_1881.png)

Текст на ней:

~~~text
Recovered preview
Chat ID: 1881
Open telegram cache msg_1881.dat
~~~

SHA-256 извлечённого PNG: `af819eb1220bc96d7e1fcdc5b783399f7806954a4771d1732aa754f732ac3f9c`.

---

## 4. Telegram и пароль

Открываем запись, на которую указывает миниатюра:

~~~bash
unzip -p tracker.zip telegram_cache/msg_1881.dat
~~~

~~~text
Hello!
Password: midnight-rain
~~~

`msg_1881.dat` — единственная запись вне почти сплошной серии `msg_1000.dat`–`msg_1500.dat`. Пароль `midnight-rain` относится к вложению письма: это подтверждает тело `email.eml`.

---

## 5. Письмо и вложенный архив

Письмо с темой `backup key` — MIME `multipart/mixed`. Текстовая часть прямо объясняет связь:

~~~text
The attachment contains an encoded flag. The password was sent via Telegram.
~~~

Вторая часть — base64-вложение `vault.zip` (2278 байт). Внутри один зашифрованный ZIP-элемент `flag.enc`; пароль из Telegram открывает его через обычный ZipCrypto. После распаковки получаем 14 472 байта, начинающиеся с `7f 45 4c 46`: это **ELF64 x86-64 PIE**, а не текстовый шифр.

~~~python
import email
import io
import zipfile

with zipfile.ZipFile("tracker.zip") as outer:
    mail = email.message_from_bytes(outer.read("email.eml"))
attachment = next(part.get_payload(decode=True) for part in mail.walk()
                  if part.get_filename() == "vault.zip")
with zipfile.ZipFile(io.BytesIO(attachment)) as vault:
    elf = vault.read("flag.enc", pwd=b"midnight-rain")
print(elf[:4], len(elf))
~~~

~~~text
b'\x7fELF' 14472
~~~

SHA-256 `flag.enc` после распаковки: `02abb4f5002e7da1a14df1c7440c0607f99cccd8b72f68cc99a52aa85e36f639`.

---

## 6. Статический разбор ELF

Строковый поиск обнаруживает в `.rodata` лишь префикс `CODEBY{`, но не полный флаг. Начиная со смещения файла `0x2020`, там лежат 35 байт шифртекста:

~~~text
045df302b87cef6a0d4e3102ee42affacb0b8dcc58ae1f5f74497187dcb4a17e3c15f4
~~~

Дизассемблирование `.text` показывает построение таблицы из 256 байт: `xorshift32` от seed `0xef7c377b`, затем перестановка Fisher–Yates. Следующий цикл длиной `0x23` (35) итераций использует начальные состояния `0x2286124b` и `0x3cd442a5`, преобразует каждый байт шифртекста и собирает строку на стеке.

~~~asm
mov ecx, 0xef7c377b    ; seed таблицы
...
mov r9d, 0x2286124b   ; первое состояние декодера
mov esi, 0x3cd442a5   ; второе состояние
...
cmp rdi, 0x23         ; 35 байт результата
~~~

ELF проверяет только префикс результата и печатает `OK` или `NO`. Сам флаг на экран он не выводит. [`poc_decode_flag.py`](poc_decode_flag.py) вручную читает `.rodata` из ELF и воспроизводит арифметику `uint32`; бинарник не запускается:

~~~bash
python poc_decode_flag.py tracker.zip
~~~

PoC выводит полный 35-байтный флаг формата `CODEBY{...}`. Для проверки результата без публикации самого флага: его SHA-256 равен `d70799a86a185a5b50711d9703f639aeaa3b15a126585af4fbfea17c9f1805d9`.

---

## 7. Полная цепочка

~~~text
tracker.zip
   │  downloads.json + recent_files.lnk → путь note_4831.pdf
   │  browser_history.sqlite → SHA1(lowercase(full_path))
   ▼
thumbnail_cache.db → запись 151 → PNG-превью
   │  Chat ID: 1881
   ▼
telegram_cache/msg_1881.dat → пароль midnight-rain
   │
   ▼
email.eml → base64-вложение vault.zip
   │  пароль открывает flag.enc
   ▼
ELF64 → .rodata +0x20, 35 байт шифртекста
   │  xorshift32 → перестановка → декодер
   ▼
CODEBY{...}
~~~


