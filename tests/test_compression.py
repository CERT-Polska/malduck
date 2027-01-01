# Copyright (C) 2018 Jurriaan Bremer.
# This file is part of Roach - https://github.com/jbremer/roach.
# See the file 'docs/LICENSE.txt' for copying permission.

import zlib

import pytest

from malduck import aplib, base64, gzip, lznt1, unhex


def test_aplib():
    assert aplib(
        base64("QVAzMhgAAAANAAAAvJpimwsAAACFEUoNaDhlbI5vIHducuxkAA==")
    ) == b"hello world"
    assert aplib(base64("aDhlbI5vIHducuxkAA==")) == b"hello world"
    assert aplib(base64("""
QVAzMhgAAABGAAAAf+p8HwEAEAA5iu7QQacB19//yAF9ff/8hwHX3//IAX19//yHAdff/8gBfX3/
/IcB19//yAF9ff/8hwHX3//IAX19//yHAdff/8gBXXf/2QqAAA==
""")) == b"A"*1024*1024 + b"\n"
    assert aplib(base64("""
QacB19//yAF9ff/8hwHX3//IAX19//yHAdff/8gBfX3//IcB19//yAF9ff/
8hwHX3//IAX19//yH\nAdff/8gBXXf/2QqAAA==
""")) == b"A"*1024*1024 + b"\n"
    assert (
        aplib(b'T\x00he quick\xecb\x0erown\xcef\xaex\x80jumps\xed\xe4veur`t?lazy\xead\xfeg\xc0\x00') ==
        b'The quick brown fox jumps over the lazy dog')


def test_gzip():
    assert gzip(base64("eJzLSM3JyVcozy/KSQEAGgsEXQ==")) == b"hello world"
    assert gzip(
        base64("H4sICCGZt1oEAzEtMQDLSM3JyVcozy/KSQEAhRFKDQsAAAA=")
    ) == b"hello world"
    assert gzip(
        base64("H4sICCOZt1oCAzEtOQDLSM3JyVcozy/KSQEAhRFKDQsAAAA=")
    ) == b"hello world"


def test_gzip_wbits():
    # Raw DEFLATE (headerless) reproducer from issue #82
    raw_deflate = unhex("0580b109000008c3ae0d3814141d7c3f4c3f7b4522")
    assert gzip(raw_deflate, -15) == b"powershell"
    assert gzip(raw_deflate, wbits=-zlib.MAX_WBITS) == b"powershell"
    assert gzip.decompress(raw_deflate, -15) == b"powershell"

    # Explicit wbits for gzip header (16 + MAX_WBITS) and auto-detect (32 + MAX_WBITS)
    gzip_data = base64("H4sICCGZt1oEAzEtMQDLSM3JyVcozy/KSQEAhRFKDQsAAAA=")
    assert gzip(gzip_data, 16 + zlib.MAX_WBITS) == b"hello world"
    assert gzip(gzip_data, 32 + zlib.MAX_WBITS) == b"hello world"

    # Explicit wbits=-15 bypasses gzip magic auto-detection even if payload starts with 1f8b08
    with pytest.raises(zlib.error):
        gzip(gzip_data, -zlib.MAX_WBITS)

    # Without wbits, raw DEFLATE still raises zlib.error as before
    with pytest.raises(zlib.error):
        gzip(raw_deflate)


def test_lznt1():
    assert lznt1(b"\x1a\xb0\x00compress\x00edtestda\x04ta\x07\x88alot") == b"compressedtestdatacompressedalot"
