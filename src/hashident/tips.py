"""Suggestions for re-running with a context hint (--from).

Tips are computed, not hardcoded: the candidates are re-ranked under each
context, and only the ones that change the top format are suggested.
"""

from __future__ import annotations

from dataclasses import dataclass

from hashident.context import context_boost
from hashident.engine import rank_key
from hashident.models import Context, Result, Signature


@dataclass(frozen=True)
class ContextTip:
    """Re-running with ``context`` would rank ``top`` first."""

    context: Context
    top: Signature


def context_tips(result: Result) -> tuple[ContextTip, ...]:
    """Contexts that would change the best candidate of an ambiguous result.

    Returns nothing if a context was already given or nothing matched.
    """
    best = result.best
    if result.context is not None or best is None:
        return ()

    tips = []
    for context in Context:
        # A hint changes scores only, so the candidates and tiers stay as they are.
        top = min(
            result.candidates,
            key=lambda c: rank_key(
                c.signature, c.tier, c.score + context_boost(c.signature, context)
            ),
        )
        if top is not best:
            tips.append(ContextTip(context=context, top=top.signature))
    return tuple(tips)
