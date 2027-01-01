# Copyright (C) 2018 Jurriaan Bremer.
# This file is part of Roach - https://github.com/jbremer/roach.
# See the file 'docs/LICENSE.txt' for copying permission.
from __future__ import absolute_import

__all__ = ["gzip", "Gzip"]

import io
import zlib
from gzip import GzipFile
from typing import Optional


class Gzip:
    r"""
    gzip/zlib decompression

    .. code-block:: python

        from malduck import gzip, unhex

        # zlib decompression
        gzip(unhex(b'789ccb48cdc9c95728cf2fca4901001a0b045d'))
        # gzip decompression (detected by 1f8b08 prefix)
        gzip(unhex(b'1f8b08082199b75a0403312d3100cb48cdc9c95728cf2fca49010085114a0d0b000000'))
        # headerless raw DEFLATE decompression
        gzip(unhex(b'0580b109000008c3ae0d3814141d7c3f4c3f7b4522'), -15)

    :param buf: Buffer to decompress
    :type buf: bytes
    :param wbits: Optional window size parameter passed directly to :func:`zlib.decompress`
        (e.g. ``-15`` for headerless raw DEFLATE streams). When omitted, ``1f8b08`` gzip
        headers are auto-detected and decompressed via :class:`gzip.GzipFile`.
    :type wbits: int, optional
    :rtype: bytes
    """

    def decompress(self, buf: bytes, wbits: Optional[int] = None) -> bytes:
        if wbits is None:
            if buf.startswith(b"\x1f\x8b\x08"):
                return GzipFile(fileobj=io.BytesIO(buf)).read()
            return zlib.decompress(buf)
        return zlib.decompress(buf, wbits)

    __call__ = decompress


gzip = Gzip()
