"""Pattern fragments and context sets shared by the signature modules."""

from __future__ import annotations

from typing import Any

from hashident.models import Charset, Context, Signature, Tier

B64 = Charset.CRYPT64.char_class  # crypt(3) base64 alphabet
SALT = r"[^$:\s]"  # crypt salts may hold any character except these
BASE64 = Charset.BASE64.char_class  # standard base64 alphabet, without padding
COLON_FIELD = r"[^:\s]{1,256}"  # one field of a colon-separated line, e.g. a salt

# The strength note of every format that salts but hashes only once.
SALTED_ONCE = "Salted, but one round of a fast hash: the salt stops lookup tables, not GPUs."


def hex_chars(length: int) -> str:
    """A pattern for exactly ``length`` hex characters of either case."""
    return f"{Charset.HEX.char_class}{{{length}}}"


def signature(
    name: str,
    popularity: float,
    example: str,
    *,
    note: str,
    tier: Tier = Tier.POSSIBLE,
    hashcat: int | None = None,
    john: str | None = None,
    **fields: Any,
) -> Signature:
    """A ``Signature``, with short names for the fields nearly every entry sets."""
    return Signature(
        name=name,
        popularity=popularity,
        example=example,
        strength_note=note,
        tier=tier,
        hashcat_mode=hashcat,
        john_format=john,
        **fields,
    )


WEB_DB = frozenset({Context.WEB, Context.DB})
WEB = frozenset({Context.WEB})
DB = frozenset({Context.DB})
LINUX = frozenset({Context.LINUX})
WINDOWS = frozenset({Context.WINDOWS})
