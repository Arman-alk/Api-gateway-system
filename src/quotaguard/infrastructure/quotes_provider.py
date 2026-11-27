"""Internal upstream quotes provider catalog."""

import random
from typing import Any

QUOTES_CATALOG: list[dict[str, Any]] = [
    {
        "id": "quote-001",
        "author": "Alan Kay",
        "quote": "The best way to predict the future is to invent it.",
        "category": "computing",
    },
    {
        "id": "quote-002",
        "author": "Edsger W. Dijkstra",
        "quote": "Simplicity is prerequisite for reliability.",
        "category": "engineering",
    },
    {
        "id": "quote-003",
        "author": "Donald Knuth",
        "quote": "Premature optimization is the root of all evil.",
        "category": "software",
    },
    {
        "id": "quote-004",
        "author": "Grace Hopper",
        "quote": "The most dangerous phrase in the language is 'we've always done it this way.'",
        "category": "innovation",
    },
    {
        "id": "quote-005",
        "author": "Linus Torvalds",
        "quote": "Talk is cheap. Show me the code.",
        "category": "open-source",
    },
    {
        "id": "quote-006",
        "author": "Ken Thompson",
        "quote": "You can't trust code that you did not totally create yourself.",
        "category": "security",
    },
    {
        "id": "quote-007",
        "author": "Fred Brooks",
        "quote": "Good judgment comes from experience, and experience comes from bad judgment.",
        "category": "wisdom",
    },
    {
        "id": "quote-008",
        "author": "Leslie Lamport",
        "quote": (
            "A distributed system is one in which the failure of a computer you didn't even "
            "know existed can render your own computer unusable."
        ),
        "category": "distributed-systems",
    },
]


class QuotesProvider:
    """Provides quote records for the protected /v1/quote endpoint."""

    @staticmethod
    def get_random_quote() -> dict[str, Any]:
        """Fetch a random quote from the internal catalog."""
        return random.choice(QUOTES_CATALOG)
