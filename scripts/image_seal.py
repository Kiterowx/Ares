import hashlib
from pathlib import Path
import re
import struct

TAG = b"ARES-IMAGE-0001!"
AUTH_TAG = b"ARES-AUTH-0001!!"
RECORD = struct.Struct("<16sQQ32s")
ZERO = bytes(32)
LIMIT = 256 * 1024 * 1024


def publisher_pin(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", value) or int(value, 16) == 0:
        raise ValueError("Se necesita el SHA-256 del certificado DER del editor")
    return bytes.fromhex(value)


def image_hash(data, pos):
    ctx = hashlib.sha256()
    ctx.update(memoryview(data)[:pos + 32])
    ctx.update(ZERO)
    ctx.update(memoryview(data)[pos + RECORD.size:])
    return ctx.digest()


def pe_hash(data, pos, length, before_signing):
    if not (64 <= length <= len(data) <= LIMIT and length % 8 == 0 and
            pos + 96 <= length and data[:2] == b"MZ"):
        raise ValueError("Tamaño o formato PE inesperado")
    pe = struct.unpack_from("<I", data, 60)[0]
    if not (64 <= pe <= 65536-176 and pe+176 <= pos and
            data[pe:pe+6] == b"PE\0\0\x64\x86" and data[pe+24:pe+26] == b"\x0b\x02" and
            struct.unpack_from("<I", data, pe+132)[0] >= 5):
        raise ValueError("Se esperaba PE32+ x64 con directorio de certificados")
    at, size = struct.unpack_from("<II", data, pe+168)
    if before_signing:
        if at or size or length != len(data):
            raise ValueError("Se esperaba una imagen sin firmar")
    else:
        if not (at == length and len(data) == at + size and 8 <= size <= 16*1024*1024 and size % 8 == 0):
            raise ValueError("Se necesita una única tabla de certificados al final del archivo")
        used, revision, kind = struct.unpack_from("<IHH", data, at)
        if not (revision == 0x200 and kind == 2 and 8 <= used <= size and size-used < 8
                and not any(data[at+used:])):
            raise ValueError("Se esperaba una firma Authenticode PKCS#7")
    body = bytearray(memoryview(data)[:length])
    body[pe+88:pe+92] = bytes(4)
    body[pe+168:pe+176] = bytes(8)
    return image_hash(body, pos)


def verify_image(data, publisher=None, *, before_signing=False):
    tag = TAG if publisher is None else AUTH_TAG
    if len(data) > LIMIT or data.count(tag) != 1 or data.count(TAG) + data.count(AUTH_TAG) != 1:
        raise ValueError("Registro de integridad ausente, repetido o de otro perfil")
    pos = data.index(tag)
    if pos + RECORD.size > len(data):
        raise ValueError("Registro de integridad incompleto")
    _, offset, length, stored = RECORD.unpack_from(data, pos)
    if publisher is None:
        good = length == len(data) and stored == image_hash(data, pos)
    else:
        good = (data[pos+64:pos+96] == publisher_pin(publisher)
                and stored == pe_hash(data, pos, length, before_signing))
    if offset != pos or not good:
        raise ValueError("El programa no coincide con la imagen de compilación")


def seal_image(path: Path, publisher=None):
    if path.is_symlink() or path.stat().st_size > LIMIT:
        raise ValueError("Imagen inesperada")
    data = bytearray(path.read_bytes())
    tag = TAG if publisher is None else AUTH_TAG
    size = RECORD.size if publisher is None else 96
    if data.count(tag) != 1 or data.count(tag + bytes(size - len(tag))) != 1:
        raise ValueError("Se esperaba un único registro sin inicializar")
    pos = data.index(tag)
    RECORD.pack_into(data, pos, tag, pos, len(data), ZERO)
    if publisher is not None:
        data[pos+64:pos+96] = publisher_pin(publisher)
        digest = pe_hash(data, pos, len(data), True)
    else:
        digest = image_hash(data, pos)
    data[pos+32:pos+64] = digest
    with path.open("r+b") as stream:
        stream.seek(pos)
        stream.write(memoryview(data)[pos:pos+size])
    verify_image(path.read_bytes(), publisher, before_signing=True)
