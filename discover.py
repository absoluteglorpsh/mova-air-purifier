#!/usr/bin/env python3
"""
MOVAhome Cloud Discovery Tool for MOVA Air Purifiers (e.g. Stellar X10 Plus).

Logs into your MOVAhome account, lists your devices, inspects device metadata,
and performs a safe read-only MIoT property scan (siid/piid) to map out all
supported sensors and controls for building a Home Assistant integration.

Dependencies: Python 3.9+, cryptography, certifi (no extra pip packages needed
if already installed).
"""

from __future__ import annotations

import argparse
import base64
import copy
import errno
import getpass
import gzip
import hashlib
import hmac
import json
import os
import random
import socket
import ssl
import struct
import sys
import time
import warnings
import zlib
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.verification import PolicyBuilder, Store

# Protocol string table (shared across Dreame / MOVA cloud infrastructure)
DREAME_STRINGS = (
    "H4sIAAAAAAAC/41U23LiOBD9FSpVQ81uLcYy4eJN8UDCMDCzCRtuAbamKCEJW4ksOZaAwNevWjYJzFN4MH36pu6jbv135XFlPJoxnDDPMBJf/XWFakGjaf9HnYNY3H3ZJOOfafPL5NWqus5xNU5wZmKVsGrgIS8sfeX/xkqymxIfjkuo5V176KY0Jliwas3z/T9s5C3WnJSW/R9i8YTEPOjtSX/xNnzpPc6TUfDYTztT1FvOZDwcdqO2DfDdzwraYLPVVkiwNiybcmrlNZe0qxLMpQVpplKWmYMVbTcDsJdTrPVeZRRSVfP+Knhr4qpyX6NeGIRiQpjWqxPM2CZjOn7H7C3lVrHiuTHiCgTDJJZm5QopUm81yyr28LwEQFBhjt4bKCwUGwyRbMcJs4Lg2swCsMuNyg3Dyd0gB8qQQkpxhhNd+DscQXSiKBOuOmLb1R8l2dMqRCXAIJP0TiUJPlW04QJC4U9a14JCiDWHFGBsj1AZEBox03WFdvOq9W/4jFqLpkBDJ2ISCgSdyvgRm3PaKo42oqSFplKch9NUcOIcq8/aeaer4nS1l0JhOs1Erhhqjeil1g1xona4AiPs5V3fW3w2qcgLvOvPTKpLZjK13dlezvJNctVFSv9zw18FpivrjNOIVWEEqo5WDjz28rv49m3yrI/bP+eD+lH29QB65dGbSF73y19N9bSc9qCne+oHz4fR63G7QY+3448LSJi7DrJr49WHNhPkA6QamJdsD9fII3clPGF2PJMU1t4P/IZfczuHrFSv13LRquo1mE/1EhuTVm2DgQemriXC9oj80ldqxb+5gmbXT2GwmIUx6Xcas2f6z9p/UJMeuaYv8e1jrddfRG1YyhuC5Q7rPtaxg3u2jsQ72nHN7QQO6EkTZbByMC7t02qXNbF738ZClFOBzUZlSbvz0B0NB92yc7TLrbbSlIFxmHPIU3aq7OBkgWX0W/KLF+DTJ1xEQUba/7Gj86UgIifiYX7r33+fNai/R5PjqH//PWzgvSOiYDG8ILFQNi6U9dOTiNw3Vu4dOK2S3eXILaGx3eiNHV4miaJcRmdOlyrJSLGb8A6ml+ZNgDBtXrN6iBsIoTVDtEX8ALFGfd0KEQlwYNWNJl6vW6TO/GbI/JAFpIVbtVoIc5e8GnP163+JjsKlZAYAAA=="
)


def _aes_ecb_encrypt_pkcs7(key: bytes, plaintext: bytes) -> bytes:
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    enc = cipher.encryptor()
    return enc.update(padded) + enc.finalize()


class MovaTLSSocket:
    """Minimal TLS 1.3 / 1.2 socket matching Dreame/MOVA cloud TLS expectations."""

    _store = None
    _store_lock = Lock()

    @staticmethod
    def _expand_label(secret: bytes, label: bytes, context: bytes, length: int, h) -> bytes:
        lbl = b"tls13 " + label
        info = struct.pack("!H", length) + bytes([len(lbl)]) + lbl + bytes([len(context)]) + context
        out = b""
        t = b""
        i = 1
        while len(out) < length:
            t = hmac.new(secret, t + info + bytes([i]), h).digest()
            out += t
            i += 1
        return out[:length]

    @staticmethod
    def _prf(secret: bytes, label: bytes, seed: bytes, length: int, h) -> bytes:
        seed = label + seed
        a = seed
        out = b""
        while len(out) < length:
            a = hmac.new(secret, a, h).digest()
            out += hmac.new(secret, a + seed, h).digest()
        return out[:length]

    def _verify_chain(self, body: bytes, tls13: bool):
        chain = []
        try:
            i = 1 + body[0] if tls13 else 0
            end = i + 3 + int.from_bytes(body[i : i + 3], "big")
            i += 3
            while i < end:
                n = int.from_bytes(body[i : i + 3], "big")
                chain.append(x509.load_der_x509_certificate(body[i + 3 : i + 3 + n]))
                i += 3 + n
                if tls13:
                    i += 2 + int.from_bytes(body[i : i + 2], "big")
            cls = type(self)
            with cls._store_lock:
                if cls._store is None:
                    certs = []
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
                        for der in ssl.create_default_context(cafile=certifi.where()).get_ca_certs(True):
                            try:
                                certs.append(x509.load_der_x509_certificate(der))
                            except ValueError:
                                pass
                    cls._store = Store(certs)
            policy = PolicyBuilder().store(cls._store)
            policy.build_server_verifier(x509.DNSName(self._sni)).verify(chain[0], chain[1:])
            return chain[0].public_key()
        except Exception as ex:
            leaf = ""
            if chain:
                subject, issuer = chain[0].subject.rfc4514_string(), chain[0].issuer.rfc4514_string()
                leaf = f" (server certificate {subject}, issuer {issuer})"
            raise ConnectionError(f"certificate verify failed: {ex}{leaf}") from ex

    @staticmethod
    def _verify_signature(key, scheme: int, signature: bytes, data: bytes):
        try:
            if scheme in (0x0804, 0x0805, 0x0806):
                h = {0x0804: hashes.SHA256, 0x0805: hashes.SHA384, 0x0806: hashes.SHA512}[scheme]()
                key.verify(signature, data, asym_padding.PSS(asym_padding.MGF1(h), h.digest_size), h)
            elif scheme in (0x0201, 0x0401, 0x0501, 0x0601):
                h = {2: hashes.SHA1, 4: hashes.SHA256, 5: hashes.SHA384, 6: hashes.SHA512}[scheme >> 8]()
                key.verify(signature, data, asym_padding.PKCS1v15(), h)
            elif scheme in (0x0403, 0x0503):
                key.verify(signature, data, ec.ECDSA(hashes.SHA256() if scheme == 0x0403 else hashes.SHA384()))
            else:
                raise ValueError(f"unexpected signature scheme {scheme:#06x}")
        except Exception as ex:
            raise ConnectionError(f"server signature verify failed: {ex}") from ex

    def __init__(self, host: str, port: int, server_name: str, timeout: float, strings: List[str]):
        self._host = host
        self._port = port
        self._sni = server_name
        self._timeout = timeout
        self._strings = strings
        self._sock: Optional[socket.socket] = None
        self._rbuf = b""
        self._appbuf = b""
        self._tls12 = False
        self.keep_alive = 8
        self.last_used = 0.0

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def _read_record(self) -> Tuple[int, bytes]:
        while len(self._rbuf) < 5:
            d = self._sock.recv(65536)
            if not d:
                raise ConnectionError("connection closed during handshake")
            self._rbuf += d
        ln = (self._rbuf[3] << 8) | self._rbuf[4]
        while len(self._rbuf) < 5 + ln:
            d = self._sock.recv(65536)
            if not d:
                raise ConnectionError("connection closed during handshake")
            self._rbuf += d
        typ = self._rbuf[0]
        body = self._rbuf[5 : 5 + ln]
        self._rbuf = self._rbuf[5 + ln :]
        return typ, body

    def connect(self) -> "MovaTLSSocket":
        self._sock = socket.create_connection((self._host, self._port), timeout=self._timeout)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes_raw()
        ext = b""
        sni = self._sni.encode("idna") if self._sni else b""
        sni_list = struct.pack("!BH", 0, len(sni)) + sni
        ext += struct.pack("!HH", 0, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
        ext += struct.pack("!HH", 23, 0)
        ext += struct.pack("!HH", 65281, 1) + b"\x00"
        g = b"".join(struct.pack("!H", x) for x in [0x001D, 0x0017, 0x0018])
        ext += struct.pack("!HH", 10, len(g) + 2) + struct.pack("!H", len(g)) + g
        ext += struct.pack("!HH", 11, 2) + b"\x01\x00"
        ext += struct.pack("!HH", 35, 0)
        sa = b"".join(
            struct.pack("!H", x) for x in [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]
        )
        ext += struct.pack("!HH", 13, len(sa) + 2) + struct.pack("!H", len(sa)) + sa
        ks = struct.pack("!HH", 0x001D, len(pub)) + pub
        ext += struct.pack("!HH", 51, len(ks) + 2) + struct.pack("!H", len(ks)) + ks
        ext += struct.pack("!HH", 45, 2) + b"\x01\x01"
        ext += struct.pack("!HH", 43, 5) + b"\x04\x03\x04\x03\x03"
        chbody = b"\x03\x03" + os.urandom(32) + bytes([32]) + os.urandom(32)
        cs = b"".join(
            struct.pack("!H", c)
            for c in [
                0x1303, 0x1301, 0x1302, 0xCCA9, 0xCCA8, 0xC02B, 0xC02F, 0xC02C,
                0xC030, 0xC009, 0xC013, 0xC00A, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
            ]
        )
        chbody += struct.pack("!H", len(cs)) + cs + b"\x01\x00"
        msg_len = 4 + len(chbody) + 2 + len(ext)
        if 256 <= msg_len < 512:
            need = max(0, 512 - msg_len - 4)
            ext += struct.pack("!HH", 21, need) + b"\x00" * need
        chbody += struct.pack("!H", len(ext)) + ext
        ch = struct.pack("!B", 1) + struct.pack("!I", len(chbody))[1:] + chbody
        self._client_random = ch[6:38]
        transcript = ch
        self._sock.sendall(b"\x16\x03\x01" + struct.pack("!H", len(ch)) + ch)

        typ, sh = self._read_record()
        while typ == 20:
            typ, sh = self._read_record()
        if typ == 21:
            raise ConnectionError(f"server sent alert {sh[1]}" if len(sh) >= 2 else "server sent alert")
        if typ != 22 or not sh or sh[0] != 2:
            raise ConnectionError("expected ServerHello")
        i = 6 + 32
        sidlen = sh[i]
        i += 1 + sidlen
        self._cipher = (sh[i] << 8) | sh[i + 1]
        i += 3
        extlen = (sh[i] << 8) | sh[i + 1]
        i += 2
        end = i + extlen
        srv_pub = None
        self._ems = False
        is_hrr = sh[6:38] == bytes.fromhex(self._strings[89])
        while i + 4 <= end:
            et = (sh[i] << 8) | sh[i + 1]
            el = (sh[i + 2] << 8) | sh[i + 3]
            ed = sh[i + 4 : i + 4 + el]
            i += 4 + el
            if et == 51 and len(ed) >= 4:
                kl = (ed[2] << 8) | ed[3]
                srv_pub = ed[4 : 4 + kl]
            elif et == 23:
                self._ems = True
        if is_hrr:
            raise ConnectionError("server requested retry")
        if srv_pub is None:
            return self._handshake_tls12(transcript, sh)

        self._h = hashlib.sha384 if self._cipher == 0x1302 else hashlib.sha256
        self._hlen = 48 if self._cipher == 0x1302 else 32
        self._keylen = 16 if self._cipher == 0x1301 else 32
        h, hlen = self._h, self._hlen
        transcript += sh
        shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(srv_pub))
        zero = b"\x00" * hlen
        early = hmac.new(zero, zero, h).digest()
        derived = self._expand_label(early, b"derived", h(b"").digest(), hlen, h)
        hs_secret = hmac.new(derived, shared, h).digest()
        c_hs = self._expand_label(hs_secret, b"c hs traffic", h(transcript).digest(), hlen, h)
        s_hs = self._expand_label(hs_secret, b"s hs traffic", h(transcript).digest(), hlen, h)
        c_hs_key = self._expand_label(c_hs, b"key", b"", self._keylen, h)
        c_hs_iv = self._expand_label(c_hs, b"iv", b"", 12, h)
        s_hs_key = self._expand_label(s_hs, b"key", b"", self._keylen, h)
        s_hs_iv = self._expand_label(s_hs, b"iv", b"", 12, h)

        sseq = 0
        buf = b""
        got_fin = False
        cert_key = None
        cert_verified = False
        while not got_fin:
            typ, body = self._read_record()
            if typ == 20:
                continue
            if typ == 21:
                raise ConnectionError(f"server sent alert {body[1]}" if len(body) >= 2 else "server sent alert")
            aad = bytes([typ]) + b"\x03\x03" + struct.pack("!H", len(body))
            nonce = bytes(a ^ b for a, b in zip(s_hs_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", sseq)))
            cipher = ChaCha20Poly1305(s_hs_key) if self._cipher == 0x1303 else AESGCM(s_hs_key)
            pt = cipher.decrypt(nonce, body, aad)
            sseq += 1
            pt = pt.rstrip(b"\x00")
            if not pt or pt[-1] != 22:
                continue
            buf += pt[:-1]
            while len(buf) >= 4:
                mlen = (buf[1] << 16) | (buf[2] << 8) | buf[3]
                if len(buf) < 4 + mlen:
                    break
                msg = buf[: 4 + mlen]
                buf = buf[4 + mlen :]
                if msg[0] == 11:
                    cert_key = self._verify_chain(msg[4:], True)
                elif msg[0] == 15 and cert_key is not None:
                    scheme = (msg[4] << 8) | msg[5]
                    if scheme not in (0x0403, 0x0503, 0x0804, 0x0805, 0x0806):
                        raise ConnectionError(f"signature scheme {scheme:#06x} not allowed in TLS 1.3")
                    sig = msg[8 : 8 + ((msg[6] << 8) | msg[7])]
                    content = b" " * 64 + b"TLS 1.3, server CertificateVerify\x00" + h(transcript).digest()
                    self._verify_signature(cert_key, scheme, sig, content)
                    cert_verified = True
                elif msg[0] == 20:
                    sfk = self._expand_label(s_hs, b"finished", b"", hlen, h)
                    expected = hmac.new(sfk, h(transcript).digest(), h).digest()
                    if not cert_verified or not hmac.compare_digest(msg[4:], expected):
                        raise ConnectionError("server Finished verify failed")
                transcript += msg
                if msg[0] == 20:
                    got_fin = True
                    break

        fk = self._expand_label(c_hs, b"finished", b"", hlen, h)
        vd = hmac.new(fk, h(transcript).digest(), h).digest()
        fin = struct.pack("!B", 20) + struct.pack("!I", len(vd))[1:] + vd
        self._sock.sendall(b"\x14\x03\x03\x00\x01\x01")
        inner = fin + b"\x16"
        aad = b"\x17\x03\x03" + struct.pack("!H", len(inner) + 16)
        nonce = bytes(a ^ b for a, b in zip(c_hs_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", 0)))
        cipher = ChaCha20Poly1305(c_hs_key) if self._cipher == 0x1303 else AESGCM(c_hs_key)
        ct = cipher.encrypt(nonce, inner, aad)
        self._sock.sendall(b"\x17\x03\x03" + struct.pack("!H", len(ct)) + ct)

        derived2 = self._expand_label(hs_secret, b"derived", h(b"").digest(), hlen, h)
        master = hmac.new(derived2, zero, h).digest()
        self._c_ap = self._expand_label(master, b"c ap traffic", h(transcript).digest(), hlen, h)
        self._s_ap = self._expand_label(master, b"s ap traffic", h(transcript).digest(), hlen, h)
        self._c_key = self._expand_label(self._c_ap, b"key", b"", self._keylen, h)
        self._c_iv = self._expand_label(self._c_ap, b"iv", b"", 12, h)
        self._s_key = self._expand_label(self._s_ap, b"key", b"", self._keylen, h)
        self._s_iv = self._expand_label(self._s_ap, b"iv", b"", 12, h)
        self._cseq = 0
        self._sseq = 0
        return self

    def _handshake_tls12(self, transcript: bytes, sh: bytes) -> "MovaTLSSocket":
        self._tls12 = True
        server_random = sh[6:38]
        if server_random[-8:-1] == b"DOWNGRD":
            raise ConnectionError("TLS downgrade detected")
        ske = None
        cert_key = None
        got_shd = False
        buf = sh
        while not got_shd:
            while len(buf) >= 4:
                mlen = (buf[1] << 16) | (buf[2] << 8) | buf[3]
                if len(buf) < 4 + mlen:
                    break
                msg = buf[: 4 + mlen]
                buf = buf[4 + mlen :]
                transcript += msg
                if msg[0] == 11:
                    cert_key = self._verify_chain(msg[4:], False)
                elif msg[0] == 12:
                    ske = msg[4 : 4 + mlen]
                elif msg[0] == 14:
                    got_shd = True
                    break
            if got_shd:
                break
            typ, body = self._read_record()
            if typ == 21:
                raise ConnectionError(f"server sent alert {body[1]}" if len(body) >= 2 else "server sent alert")
            if typ != 22:
                continue
            buf += body
        if ske is None or cert_key is None:
            raise ConnectionError("no ServerKeyExchange or Certificate")
        named_curve = (ske[1] << 8) | ske[2]
        pk_len = ske[3]
        server_pub = ske[4 : 4 + pk_len]
        sig_at = 4 + pk_len
        sig = ske[sig_at + 4 : sig_at + 4 + ((ske[sig_at + 2] << 8) | ske[sig_at + 3])]
        self._verify_signature(
            cert_key,
            (ske[sig_at] << 8) | ske[sig_at + 1],
            sig,
            self._client_random + server_random + ske[:sig_at],
        )
        if named_curve == 0x001D:
            my = x25519.X25519PrivateKey.generate()
            my_pub = my.public_key().public_bytes_raw()
            shared = my.exchange(x25519.X25519PublicKey.from_public_bytes(server_pub))
        else:
            curve = {0x0017: ec.SECP256R1(), 0x0018: ec.SECP384R1(), 0x0019: ec.SECP521R1()}[named_curve]
            my = ec.generate_private_key(curve)
            my_pub = my.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            shared = my.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, server_pub))
        self._h = hashlib.sha384 if self._cipher in (0xC030, 0xC02C, 0xC024, 0xC028, 0x009F, 0x006B) else hashlib.sha256
        ph = self._h
        self._keylen = 32 if self._cipher in (0xC030, 0xC02C, 0x009D, 0xCCA8, 0xCCA9, 0x1302, 0x1303) else 16
        keylen = self._keylen
        cke_body = bytes([len(my_pub)]) + my_pub
        cke = bytes([16]) + struct.pack("!I", len(cke_body))[1:] + cke_body
        transcript += cke
        if self._ems:
            master = self._prf(shared, b"extended master secret", ph(transcript).digest(), 48, ph)
        else:
            master = self._prf(shared, b"master secret", self._client_random + server_random, 48, ph)
        ivlen = 12 if self._cipher in (0xCCA8, 0xCCA9) else 4
        kb = self._prf(master, b"key expansion", server_random + self._client_random, 2 * keylen + 2 * ivlen, ph)
        self._c_key = kb[0:keylen]
        self._s_key = kb[keylen : 2 * keylen]
        self._c_iv = kb[2 * keylen : 2 * keylen + ivlen]
        self._s_iv = kb[2 * keylen + ivlen : 2 * keylen + 2 * ivlen]
        self._cseq = 0
        self._sseq = 0
        self._sock.sendall(b"\x16\x03\x03" + struct.pack("!H", len(cke)) + cke)
        self._sock.sendall(b"\x14\x03\x03\x00\x01\x01")
        vd = self._prf(master, b"client finished", ph(transcript).digest(), 12, ph)
        fin = bytes([20]) + struct.pack("!I", len(vd))[1:] + vd
        transcript += fin
        enc = self._encrypt12(22, fin)
        self._sock.sendall(b"\x16\x03\x03" + struct.pack("!H", len(enc)) + enc)
        ccs_seen = False
        while True:
            typ, body = self._read_record()
            if typ == 20:
                ccs_seen = True
                continue
            if typ == 21:
                raise ConnectionError("alert")
            if typ == 22:
                if ccs_seen:
                    svd = self._prf(master, b"server finished", ph(transcript).digest(), 12, ph)
                    if not hmac.compare_digest(self._decrypt12(22, body), b"\x14\x00\x00\x0c" + svd):
                        raise ConnectionError("server Finished verify failed")
                    break
                transcript += body
        return self

    def _encrypt12(self, content_type: int, plaintext: bytes) -> bytes:
        chacha = self._cipher in (0xCCA8, 0xCCA9)
        cipher = ChaCha20Poly1305(self._c_key) if chacha else AESGCM(self._c_key)
        aad = struct.pack("!Q", self._cseq) + bytes([content_type]) + b"\x03\x03" + struct.pack("!H", len(plaintext))
        if chacha:
            nonce = bytes(a ^ b for a, b in zip(self._c_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", self._cseq)))
            ct = cipher.encrypt(nonce, plaintext, aad)
            self._cseq += 1
            return ct
        explicit = struct.pack("!Q", self._cseq)
        ct = cipher.encrypt(self._c_iv + explicit, plaintext, aad)
        self._cseq += 1
        return explicit + ct

    def _decrypt12(self, content_type: int, body: bytes) -> bytes:
        chacha = self._cipher in (0xCCA8, 0xCCA9)
        cipher = ChaCha20Poly1305(self._s_key) if chacha else AESGCM(self._s_key)
        if chacha:
            nonce = bytes(a ^ b for a, b in zip(self._s_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", self._sseq)))
            aad = struct.pack("!Q", self._sseq) + bytes([content_type]) + b"\x03\x03" + struct.pack("!H", len(body) - 16)
            pt = cipher.decrypt(nonce, body, aad)
            self._sseq += 1
            return pt
        explicit = body[:8]
        ct = body[8:]
        aad = struct.pack("!Q", self._sseq) + bytes([content_type]) + b"\x03\x03" + struct.pack("!H", len(ct) - 16)
        pt = cipher.decrypt(self._s_iv + explicit, ct, aad)
        self._sseq += 1
        return pt

    def send(self, data: bytes) -> int:
        data = bytes(data)
        total = 0
        while data:
            chunk = data[:16384]
            data = data[16384:]
            if self._tls12:
                enc = self._encrypt12(23, chunk)
            else:
                inner = chunk + b"\x17"
                aad = b"\x17\x03\x03" + struct.pack("!H", len(inner) + 16)
                nonce = bytes(a ^ b for a, b in zip(self._c_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", self._cseq)))
                cipher = ChaCha20Poly1305(self._c_key) if self._cipher == 0x1303 else AESGCM(self._c_key)
                enc = cipher.encrypt(nonce, inner, aad)
                self._cseq += 1
            self._sock.sendall(b"\x17\x03\x03" + struct.pack("!H", len(enc)) + enc)
            total += len(chunk)
        return total

    def _fill_once(self) -> bool:
        try:
            d = self._sock.recv(65536)
        except BlockingIOError:
            return False
        except OSError as ex:
            if ex.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return False
            raise
        if not d:
            raise ConnectionError("connection closed")
        self._rbuf += d
        processed = False
        while len(self._rbuf) >= 5:
            ln = (self._rbuf[3] << 8) | self._rbuf[4]
            if len(self._rbuf) < 5 + ln:
                break
            typ = self._rbuf[0]
            body = self._rbuf[5 : 5 + ln]
            self._rbuf = self._rbuf[5 + ln :]
            processed = True
            if typ == 20:
                continue
            if typ == 21:
                raise ConnectionError("tls alert")
            if self._tls12:
                pt = self._decrypt12(typ, body)
                if typ == 23:
                    self._appbuf += pt
                continue
            aad = bytes([typ]) + b"\x03\x03" + struct.pack("!H", len(body))
            nonce = bytes(a ^ b for a, b in zip(self._s_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", self._sseq)))
            cipher = ChaCha20Poly1305(self._s_key) if self._cipher == 0x1303 else AESGCM(self._s_key)
            pt = cipher.decrypt(nonce, body, aad)
            self._sseq += 1
            pt = pt.rstrip(b"\x00")
            if not pt:
                continue
            it = pt[-1]
            payload = pt[:-1]
            if it == 23:
                self._appbuf += payload
            elif it == 22:
                m = payload
                while len(m) >= 4:
                    mt = m[0]
                    mlen = (m[1] << 16) | (m[2] << 8) | m[3]
                    mbody = m[4 : 4 + mlen]
                    m = m[4 + mlen :]
                    if mt == 0x18:
                        request = mbody[0] if mbody else 0
                        self._s_ap = self._expand_label(self._s_ap, b"traffic upd", b"", self._hlen, self._h)
                        self._s_key = self._expand_label(self._s_ap, b"key", b"", self._keylen, self._h)
                        self._s_iv = self._expand_label(self._s_ap, b"iv", b"", 12, self._h)
                        self._sseq = 0
                        if request == 1:
                            upd = b"\x18\x00\x00\x01\x00" + b"\x16"
                            uaad = b"\x17\x03\x03" + struct.pack("!H", len(upd) + 16)
                            unonce = bytes(
                                a ^ b for a, b in zip(self._c_iv, b"\x00\x00\x00\x00" + struct.pack("!Q", self._cseq))
                            )
                            ucipher = ChaCha20Poly1305(self._c_key) if self._cipher == 0x1303 else AESGCM(self._c_key)
                            uct = ucipher.encrypt(unonce, upd, uaad)
                            self._cseq += 1
                            self._sock.sendall(b"\x17\x03\x03" + struct.pack("!H", len(uct)) + uct)
                            self._c_ap = self._expand_label(self._c_ap, b"traffic upd", b"", self._hlen, self._h)
                            self._c_key = self._expand_label(self._c_ap, b"key", b"", self._keylen, self._h)
                            self._c_iv = self._expand_label(self._c_ap, b"iv", b"", 12, self._h)
                            self._cseq = 0
            elif it == 21:
                raise ConnectionError("tls alert")
        return processed

    def recv(self, n: int = 4096) -> bytes:
        while not self._appbuf:
            got = self._fill_once()
            if not got and self._sock.gettimeout() == 0.0:
                raise BlockingIOError(errno.EAGAIN, "no data")
        r = self._appbuf[:n]
        self._appbuf = self._appbuf[n:]
        return r


class MovaCloudClient:
    """Minimal MOVAhome / Dreamehome cloud HTTP client."""

    def __init__(self, username: str, password: str, country: str = "eu", account_type: str = "mova"):
        self._username = username
        self._password = password
        self._country = country
        self._account_type = account_type
        self._conns: Dict[Tuple[str, int], MovaTLSSocket] = {}
        self._id = random.randint(1, 100)
        self._vs = hashlib.md5(os.urandom(16)).hexdigest()

        self._strings: List[str] = json.loads(
            zlib.decompress(base64.b64decode(DREAME_STRINGS), zlib.MAX_WBITS | 32)
        )
        if account_type == "mova":
            self._strings[0] = self._strings[50]
            self._strings[3] = self._strings[51]
            self._strings[5] = f"{self._strings[5][:5]}2"
            self._cid = self._strings[56].encode("utf-8")
            self._vid = self._strings[66]
            self._au = self._strings[70]
            self._ua = self._strings[69]
            self._mt = True
        else:
            self._cid = self._strings[55].encode("utf-8")
            self._vid = self._strings[65]
            self._au = self._strings[4].split()[-1]
            self._ua = self._strings[79]
            self._mt = True

        self._key: Optional[str] = None
        self._region: Optional[str] = None
        self._lang: Optional[str] = None
        self._ccode: Optional[str] = None
        self._ti: Optional[str] = None

    def get_api_url(self) -> str:
        return f"https://{self._country}{self._strings[0]}:{self._strings[1]}"

    @staticmethod
    def _s(base: str, tag: str) -> str:
        return hashlib.md5(f"{base}{tag}".encode("utf-8")).hexdigest()

    def _close_conn(self, key: Tuple[str, int]) -> None:
        sock = self._conns.pop(key, None)
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def close(self) -> None:
        for k in list(self._conns):
            self._close_conn(k)

    def _http(self, method: str, url: str, headers: Dict[str, str], body: Optional[str], timeout: float = 10.0) -> Tuple[int, bytes]:
        s = self._strings
        u = urlsplit(url)
        host, port = u.hostname, (u.port or 443)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        host_hdr = host if port == 443 else f"{host}:{port}"
        data = body.encode("utf-8") if isinstance(body, str) else body
        key = (host, port)

        for _ in range(2):
            sock = self._conns.get(key)
            if sock is not None and time.monotonic() - sock.last_used > sock.keep_alive:
                self._close_conn(key)
                sock = None
            fresh = sock is None
            if fresh:
                sock = MovaTLSSocket(host, port, host, timeout, s).connect()
                sock.keep_alive = 8
                sock.last_used = time.monotonic()
                self._conns[key] = sock
            try:
                sock.settimeout(timeout)
                lines = [f"{method} {path} HTTP/1.1"]
                host_done = cl_done = False
                for k, v in headers.items():
                    if v is None:
                        continue
                    lk = k.lower()
                    if lk == s[83]:
                        host_done = True
                    elif lk == s[84]:
                        cl_done = True
                    lines.append(f"{k}: {v}")
                    if lk == s[88] and data is not None and not cl_done:
                        lines.append(f"{s[84]}: {len(data)}")
                        cl_done = True
                    elif lk == s[43] and not host_done:
                        lines.append(f"{s[83]}: {host_hdr}")
                        host_done = True
                if data is not None and not cl_done:
                    lines.append(f"{s[84]}: {len(data)}")
                if not host_done:
                    lines.insert(1, f"{s[83]}: {host_hdr}")
                sock.send(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
                if data:
                    sock.send(data)

                buf = [b""]

                def read_line() -> bytes:
                    while b"\r\n" not in buf[0]:
                        buf[0] += sock.recv(4096)
                    ln, _, rest = buf[0].partition(b"\r\n")
                    buf[0] = rest
                    return ln

                def read_n(n: int) -> bytes:
                    while len(buf[0]) < n:
                        buf[0] += sock.recv(65536)
                    r = buf[0][:n]
                    buf[0] = buf[0][n:]
                    return r

                status = int(read_line().split(b" ", 2)[1])
                hdrs: Dict[str, str] = {}
                while True:
                    h = read_line()
                    if h == b"":
                        break
                    hk, _, hv = h.partition(b":")
                    hdrs[hk.decode("latin1").strip().lower()] = hv.decode("latin1").strip()

                if "chunked" in hdrs.get(s[85], "").lower():
                    content = b""
                    while True:
                        size = int(read_line().split(b";")[0], 16)
                        if size == 0:
                            read_line()
                            break
                        content += read_n(size)
                        read_n(2)
                elif s[84] in hdrs:
                    content = read_n(int(hdrs[s[84]]))
                else:
                    content = buf[0]
                    try:
                        while True:
                            content += sock.recv(65536)
                    except (ConnectionError, OSError):
                        pass
                    self._close_conn(key)

                enc = hdrs.get(s[86], "").lower()
                if "gzip" in enc:
                    content = gzip.decompress(content)
                elif "deflate" in enc:
                    content = zlib.decompress(content)

                if hdrs.get(s[87], "").lower() == "close":
                    self._close_conn(key)
                else:
                    sock.last_used = time.monotonic()
                return status, content
            except (ConnectionError, OSError) as ex:
                self._close_conn(key)
                if isinstance(ex, TimeoutError) or fresh:
                    raise
        raise ConnectionError("request failed")

    def _base_headers(self, content_type: str) -> Dict[str, str]:
        s = self._strings
        meta = f"{s[59]}{self._vid}"
        if self._mt:
            meta += (
                f"{s[71]}{self._s(self._username, 'c')[:8]}"
                f"{s[72]}{self._s(self._username, 'w')[:8]}"
                f"{s[73]}{self._vs}"
            )
        headers = {
            s[42].lower(): self._ua,
            s[58]: meta,
            s[88]: "gzip",
        }
        if self._region and self._lang and self._ccode:
            raw = f"{self._region}|{self._lang}|{self._ccode}".encode("utf-8")
            headers[s[60]] = base64.b64encode(_aes_ecb_encrypt_pkcs7(self._cid, raw)).decode()
        headers[s[44]] = self._ti if self._ti else s[5]
        headers[s[43]] = "Basic " + self._au
        if self._account_type == "mova":
            headers[s[61]] = s[62]
        headers[s[45]] = content_type
        return headers

    def _auth_headers(self, content_type: str) -> Dict[str, str]:
        headers = self._base_headers(content_type)
        if self._key:
            headers[self._strings[41]] = self._key
        return headers

    def _spliced(self, obj: Dict[str, Any], top: bool) -> str:
        parts = []
        for k in sorted(obj.keys()):
            v = obj[k]
            if isinstance(v, dict):
                inner = self._spliced(v, False)
                parts.append(f"{k}=[{inner}]" if inner else f"{k}=]")
            elif isinstance(v, list):
                if top:
                    parts.append(f"{k}={json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False)}")
            elif isinstance(v, bool):
                parts.append(f"{k}={'true' if v else 'false'}")
            elif v is None:
                parts.append(f"{k}=null")
            elif top:
                parts.append(f"{k}={v}")
            else:
                parts.append(f"{k}={json.dumps(v, ensure_ascii=False)}")
        return "&".join(parts)

    def _signed(self, params: Dict[str, Any]) -> Dict[str, Any]:
        ms = int(time.time() * 1000)
        base = self._spliced(params, True) + str(ms) + self._cid.decode("utf-8")
        result = dict(params)
        result[self._strings[63]] = hashlib.md5(base.encode("utf-8")).hexdigest()
        result[self._strings[64]] = ms
        return result

    def login(self) -> bool:
        s = self._strings
        pw = hashlib.md5((self._password + s[2]).encode("utf-8")).hexdigest()
        body = f"{s[74]}{quote(self._username, safe='')}{s[11]}{pw}"
        headers = self._base_headers("application/x-www-form-urlencoded")
        url = self.get_api_url() + s[12]
        status, content = self._http("POST", url, headers, body, timeout=15.0)
        if status == 200:
            data = json.loads(content)
            if s[13] in data:
                self._key = data.get(s[13])
                self._region = data.get("region")
                self._lang = data.get("lang")
                self._ccode = data.get("country")
                self._ti = data.get(s[17])
                return True
        print(f"Login failed (HTTP {status}): {content.decode('utf-8', 'replace')}", file=sys.stderr)
        return False

    def api_call(self, path: str, params: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> Any:
        body = None
        if isinstance(params, dict):
            body = json.dumps(self._signed(params), separators=(",", ":"))
        headers = self._auth_headers(self._strings[46])
        status, content = self._http("POST", f"{self.get_api_url()}/{path}", headers, body, timeout=timeout)
        if status != 200:
            print(f"API call {path} failed (HTTP {status}): {content.decode('utf-8', 'replace')[:300]}", file=sys.stderr)
            return None
        return json.loads(content)

    def get_devices(self) -> List[Dict[str, Any]]:
        s = self._strings
        resp = self.api_call(f"{s[18]}/{s[19]}/{s[22]}/{s[23]}")
        if resp and resp.get("code") == 0 and "data" in resp:
            return list(resp["data"].get("page", {}).get("records", []))
        print(f"Unexpected get_devices response: {resp}", file=sys.stderr)
        return []

    def get_device_info(self, did: str) -> Optional[Dict[str, Any]]:
        s = self._strings
        resp = self.api_call(f"{s[18]}/{s[19]}/{s[22]}/{s[24]}", {"did": str(did)})
        if resp and resp.get("code") == 0:
            return resp.get("data")
        return None

    def get_cloud_properties(self, did: str, keys: List[str]) -> Any:
        s = self._strings
        return self.api_call(f"{s[18]}/{s[20]}/{s[36]}", {"did": str(did), "keys": keys})

    def send_miot(self, did: str, bind_domain: Optional[str], method: str, params: Any, timeout: float = 10.0) -> Any:
        s = self._strings
        host_suffix = f"-{bind_domain.split('.')[0]}" if bind_domain else ""
        self._id += 1
        payload = {
            "did": str(did),
            "id": self._id,
            "data": {
                "did": str(did),
                "id": self._id,
                "method": method,
                "params": params,
            },
        }
        return self.api_call(f"{s[32]}{host_suffix}/{s[22]}/{s[33]}", payload, timeout=timeout)


def redact_device(dev: Dict[str, Any]) -> Dict[str, Any]:
    """Strip sensitive user/device identifiers so the JSON report is safe to share."""
    clean = copy.deepcopy(dev)
    for key in (
        "id", "did", "mac", "masterUid", "masterUid2UUID", "masterName",
        "customName", "uid", "token", "key", "bssid", "ssid",
    ):
        if key in clean:
            clean[key] = "<REDACTED>"
    if isinstance(clean.get("sn"), str) and len(clean["sn"]) > 6:
        clean["sn"] = clean["sn"][:6] + "*" * (len(clean["sn"]) - 6)
    return clean


def _redact_did(obj: Any, did: str) -> Any:
    text = json.dumps(obj, ensure_ascii=False)
    return json.loads(text.replace(str(did), "<REDACTED>"))


def scan_properties(
    client: MovaCloudClient,
    did: str,
    bind_domain: Optional[str],
    siid_max: int,
    piid_max: int,
    batch_size: int = 5,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read-only MIoT property scan across siid 1..siid_max, piid 1..piid_max."""
    diagnostics: Dict[str, Any] = {}

    # 1. Single-property diagnostic probe on (siid=2, piid=1)
    print("\nRunning single-property diagnostic probe (siid=2, piid=1)...")
    probe_raw = client.send_miot(did, bind_domain, "get_properties", [{"did": str(did), "siid": 2, "piid": 1}])
    diagnostics["probe_2_1"] = _redact_did(probe_raw, did)
    print(f"  Raw response (siid=2, piid=1): {json.dumps(diagnostics['probe_2_1'], ensure_ascii=False)[:300]}")

    # 2. Scan MIoT properties — record any item that returns a value or non-negative code
    found: List[Dict[str, Any]] = []
    code_counts: Dict[str, int] = {}
    queries = [{"did": str(did), "siid": s, "piid": p} for s in range(1, siid_max + 1) for p in range(1, piid_max + 1)]
    total_batches = (len(queries) + batch_size - 1) // batch_size

    print(f"\nScanning MIoT properties (siid 1..{siid_max}, piid 1..{piid_max}, batch_size={batch_size})...")
    error_samples: List[Any] = []
    for idx in range(0, len(queries), batch_size):
        batch = queries[idx : idx + batch_size]
        batch_num = idx // batch_size + 1
        sys.stdout.write(f"\r  Batch {batch_num}/{total_batches} (found {len(found)} properties)...")
        sys.stdout.flush()

        resp = client.send_miot(did, bind_domain, "get_properties", batch, timeout=10.0)
        res = resp.get("data", {}).get("result") if isinstance(resp, dict) and isinstance(resp.get("data"), dict) else None
        if isinstance(res, list):
            for item in res:
                if not isinstance(item, dict):
                    continue
                code = item.get("code")
                code_key = str(code)
                code_counts[code_key] = code_counts.get(code_key, 0) + 1
                if "value" in item or (isinstance(code, int) and code >= 0):
                    found.append({
                        "siid": item.get("siid"),
                        "piid": item.get("piid"),
                        "code": code,
                        "value": item.get("value"),
                    })
        elif len(error_samples) < 3:
            error_samples.append(_redact_did(resp, did))
        time.sleep(0.15)

    print(f"\r  Scan complete! Found {len(found)} readable properties.{' ' * 20}")
    print(f"  Response code distribution: {code_counts}")
    diagnostics["code_counts"] = code_counts
    if error_samples:
        diagnostics["error_samples"] = error_samples
        print(f"  Sample non-list responses: {json.dumps(error_samples[0], ensure_ascii=False)[:300]}")
    return found, diagnostics


def main() -> int:
    parser = argparse.ArgumentParser(description="Discover MOVAhome air purifier model & MIoT properties.")
    parser.add_argument("--username", "-u", help="MOVAhome email or phone number")
    parser.add_argument("--country", "-c", default="eu", help="Cloud region: eu, us, cn, sg, kr, ru (default: eu)")
    parser.add_argument("--account-type", choices=["mova", "dreame"], default="mova", help="Account type (default: mova)")
    parser.add_argument("--siid-max", type=int, default=10, help="Max siid to scan (default: 10)")
    parser.add_argument("--piid-max", type=int, default=15, help="Max piid per siid to scan (default: 15)")
    parser.add_argument("--batch-size", type=int, default=5, help="Properties per request (default: 5)")
    parser.add_argument("--out", default="discovery_report.json", help="Output redacted JSON report path")
    args = parser.parse_args()

    username = args.username or input("MOVAhome email/username: ").strip()
    password = getpass.getpass("MOVAhome password: ")

    client = MovaCloudClient(username, password, country=args.country, account_type=args.account_type)
    try:
        print(f"\nLogging into {args.account_type.upper()} cloud ({args.country})...")
        if not client.login():
            print("\nTip: If you signed up with Apple/Google SSO, set a standalone password in the MOVAhome app.")
            print("     Also verify your --country region (eu, us, cn, sg, kr, ru).")
            return 1
        print("Login successful!")

        devices = client.get_devices()
        if not devices:
            print("No devices found on this account/region.")
            return 1

        print(f"\nFound {len(devices)} device(s):")
        for i, d in enumerate(devices):
            name = d.get("customName") or d.get("deviceInfo", {}).get("displayName") or "Unnamed"
            print(f"  [{i}] {name} | model={d.get('model')} | online={d.get('online')} | bindDomain={d.get('bindDomain')}")

        if len(devices) == 1:
            choice = 0
        else:
            choice = int(input(f"\nSelect device index [0-{len(devices) - 1}]: ").strip())

        target = devices[choice]
        did = str(target["did"])
        bind_domain = target.get("bindDomain")

        print(f"\nFetching detailed info for model={target.get('model')}...")
        detail = client.get_device_info(did) or target
        bind_domain = detail.get("bindDomain") or bind_domain

        props, diagnostics = scan_properties(
            client, did, bind_domain, args.siid_max, args.piid_max, batch_size=args.batch_size
        )

        print("\nDiscovered MIoT properties:")
        for p in props:
            print(f"  siid={p['siid']:2d}, piid={p['piid']:2d} (code={p['code']}) -> {p['value']!r}")

        report = {
            "account_type": args.account_type,
            "country": args.country,
            "device_summary": redact_device(target),
            "device_detail": redact_device(detail),
            "diagnostics": diagnostics,
            "properties": props,
        }
        out_path = Path(args.out)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved redacted report to: {out_path.resolve()}")
        print("Sensitive fields (did, mac, uid, sn tail) have been redacted so you can safely share it.")
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
