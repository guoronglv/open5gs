"""AES-256-CTR + HMAC-SHA256 for Ki/OPc at rest. Python 3.6+ stdlib only."""
import hashlib
import hmac
import os
from pathlib import Path

PREFIX = 'enc1:'
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(value):
    return ((value << 1) ^ 0x1B) & 0xFF if value & 0x80 else (value << 1) & 0xFF


def _expand_key(key):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= _RCON[i // 8]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - 8][j] ^ temp[j] for j in range(4)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(15)]


def _add_round(state, rnd):
    for i in range(16):
        state[i] ^= rnd[i]


def _sub_bytes(state):
    for i in range(16):
        state[i] = _SBOX[state[i]]


def _shift_rows(state):
    state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]


def _mix_columns(state):
    for col in range(4):
        i = col * 4
        a, b, c, d = state[i:i + 4]
        state[i] = _xtime(a) ^ _xtime(b) ^ b ^ c ^ d
        state[i + 1] = a ^ _xtime(b) ^ _xtime(c) ^ c ^ d
        state[i + 2] = a ^ b ^ _xtime(c) ^ _xtime(d) ^ d
        state[i + 3] = _xtime(a) ^ a ^ b ^ c ^ _xtime(d)


def aes256_encrypt_block(key, block):
    rounds = _expand_key(key)
    state = list(block)
    _add_round(state, rounds[0])
    for rnd in range(1, 14):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round(state, rounds[rnd])
    _sub_bytes(state)
    _shift_rows(state)
    _add_round(state, rounds[14])
    return bytes(state)


def _aes_ctr(key, iv, data):
    out = bytearray()
    counter = bytearray(iv)
    offset = 0
    while offset < len(data):
        stream = aes256_encrypt_block(key, bytes(counter))
        chunk = data[offset:offset + 16]
        out.extend(a ^ b for a, b in zip(chunk, stream))
        offset += 16
        for i in range(15, -1, -1):
            counter[i] = (counter[i] + 1) & 0xFF
            if counter[i]:
                break
    return bytes(out)


def _chmod_private(path):
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass


def key_path_for(db_path):
    return Path(str(db_path) + '.key')


def load_or_create_key(db_path):
    path = key_path_for(db_path)
    if path.exists():
        if path.is_symlink() or not path.is_file():
            raise ValueError('数据库密钥须为普通文件')
        data = path.read_bytes()
        if len(data) != 32:
            raise ValueError('数据库密钥长度无效')
        _chmod_private(path)
        return data
    path.parent.mkdir(parents=True, exist_ok=True)
    data = os.urandom(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    if hasattr(os, 'O_BINARY'):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    _chmod_private(path)
    return data


def _derive(master):
    enc = hmac.new(master, b'enc', hashlib.sha256).digest()
    mac = hmac.new(master, b'mac', hashlib.sha256).digest()
    return enc, mac


def encrypt_secret(master, plaintext):
    if not isinstance(plaintext, str):
        raise ValueError('密钥明文无效')
    enc_key, mac_key = _derive(master)
    iv = os.urandom(16)
    raw = plaintext.encode('ascii')
    cipher = _aes_ctr(enc_key, iv, raw)
    tag = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
    return PREFIX + (iv + tag + cipher).hex()


def decrypt_secret(master, stored):
    if not isinstance(stored, str):
        raise ValueError('密钥密文无效')
    if not stored.startswith(PREFIX):
        return stored, False
    blob = bytes.fromhex(stored[len(PREFIX):])
    if len(blob) < 48:
        raise ValueError('密钥密文长度无效')
    iv, tag, cipher = blob[:16], blob[16:48], blob[48:]
    enc_key, mac_key = _derive(master)
    expect = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError('密钥密文校验失败')
    return _aes_ctr(enc_key, iv, cipher).decode('ascii'), True


def wrap_hex_secret(master, value):
    text = (value or '').strip()
    if text.startswith(PREFIX):
        plain, _ = decrypt_secret(master, text)
        return encrypt_secret(master, plain)
    return encrypt_secret(master, text)


def unwrap_hex_secret(master, value):
    text = (value or '').strip()
    if text.startswith(PREFIX):
        plain, _ = decrypt_secret(master, text)
        return plain, False
    return text, True
