"""Pinewick's catalog. Fictional products; prices in cents.

The Arlo lounge chair has no fixed price: Flagsmith's experiment decides it.
"""

from __future__ import annotations

from typing import Any

CHAIR = "arlo-lounge-chair"
CATEGORIES = {"seating": "Seating", "tables": "Tables", "lighting": "Lighting", "textiles": "Textiles"}
WOOD = ["Oiled oak", "Smoked oak"]
BOUCLE = ["Oat bouclé", "Charcoal wool"]

PRODUCTS: dict[str, dict[str, Any]] = {
    CHAIR: {
        "name": "Arlo lounge chair", "category": "seating", "price": None, "options": BOUCLE,
        "art": "chair", "tint": "sage", "collection": "Living room",
        "lede": "A low, deep seat in oat bouclé on a solid walnut frame. Built to be sat in every "
                "evening for twenty years.",
        "specs": [("Frame", "Solid walnut"), ("Upholstery", "Wool bouclé"), ("Size", "31″ × 33″ × 30″")],
        "care": "Kiln-dried walnut, joined by hand and finished with hardwax oil. The bouclé is 80% "
                "wool. Vacuum it gently, and blot spills rather than rubbing them.",
        "delivery": "White-glove delivery in 2 to 3 weeks"},
    "arlo-ottoman": {
        "name": "Arlo ottoman", "category": "seating", "price": 49_000, "options": BOUCLE,
        "art": "ottoman", "tint": "sage", "collection": "Living room",
        "lede": "The lounge chair's footrest, on the same walnut frame.",
        "specs": [("Frame", "Solid walnut"), ("Upholstery", "Wool bouclé"), ("Size", "24″ × 18″ × 16″")],
        "care": "Vacuum the bouclé gently. Wipe the frame with a dry cloth.",
        "delivery": "White-glove delivery in 2 to 3 weeks"},
    "wren-dining-chair": {
        "name": "Wren dining chair", "category": "seating", "price": 42_000, "options": WOOD,
        "art": "dining_chair", "tint": "linen", "collection": "Dining",
        "lede": "A light oak chair with a woven paper-cord seat. Stacks two high.",
        "specs": [("Frame", "Solid oak"), ("Seat", "Paper cord"), ("Size", "19″ × 20″ × 31″")],
        "care": "Wipe with a damp cloth. Re-oil the oak once a year.",
        "delivery": "Ships in 1 to 2 weeks"},
    "tern-side-table": {
        "name": "Tern side table", "category": "tables", "price": 64_000, "options": WOOD,
        "art": "table", "tint": "linen", "collection": "Living room",
        "lede": "A round oak top on a single turned leg. Sized for a lamp and a book.",
        "specs": [("Wood", "Solid oak"), ("Top", "18″ round"), ("Height", "22″")],
        "care": "Use coasters. Re-oil the top once a year.",
        "delivery": "Ships in 1 to 2 weeks"},
    "oslo-coffee-table": {
        "name": "Oslo coffee table", "category": "tables", "price": 89_000, "options": WOOD,
        "art": "coffee_table", "tint": "sage", "collection": "Living room",
        "lede": "A low oak table with rounded corners and a shelf underneath.",
        "specs": [("Wood", "Solid oak"), ("Top", "44″ × 24″"), ("Height", "15″")],
        "care": "Use coasters. Re-oil the top once a year.",
        "delivery": "White-glove delivery in 2 to 3 weeks"},
    "halden-floor-lamp": {
        "name": "Halden floor lamp", "category": "lighting", "price": 78_000,
        "options": ["Linen shade", "Paper shade"], "art": "lamp", "tint": "sage",
        "collection": "Lighting", "lede": "A tall blackened-steel stem under a pleated shade. Warm, "
                                          "even light for reading.",
        "specs": [("Stem", "Blackened steel"), ("Height", "62″"), ("Bulb", "E26, up to 60 W")],
        "care": "Dust the shade with a soft brush.",
        "delivery": "Ships in 3 to 5 days"},
    "fen-pendant": {
        "name": "Fen pendant", "category": "lighting", "price": 34_000, "options": ["Paper", "Linen"],
        "art": "pendant", "tint": "linen", "collection": "Lighting",
        "lede": "A wide paper dome that softens a single bulb into a glow.",
        "specs": [("Shade", "Rice paper"), ("Width", "24″"), ("Cord", "10 ft, cut to length")],
        "care": "Dust with a soft brush. Keep away from damp rooms.",
        "delivery": "Ships in 3 to 5 days"},
    "moss-wool-throw": {
        "name": "Moss wool throw", "category": "textiles", "price": 26_000, "options": ["Moss", "Oat"],
        "art": "throw_art", "tint": "linen", "collection": "Textiles",
        "lede": "A heavy lambswool throw, woven in a broad rib and finished with a short fringe.",
        "specs": [("Fiber", "Lambswool"), ("Size", "50″ × 70″"), ("Weight", "3 lb")],
        "care": "Dry clean, or hand wash cold and dry flat.",
        "delivery": "Ships in 3 to 5 days"},
    "dune-cushion": {
        "name": "Dune cushion", "category": "textiles", "price": 6_800, "options": ["Sand", "Rust"],
        "art": "cushion", "tint": "sage", "collection": "Textiles",
        "lede": "A washed linen cover over a feather insert. 20 inches square.",
        "specs": [("Cover", "Washed linen"), ("Insert", "Feather"), ("Size", "20″ × 20″")],
        "care": "Machine wash the cover cold. Tumble dry low.",
        "delivery": "Ships in 3 to 5 days"},
}
PAIRS = {CHAIR: ["arlo-ottoman", "tern-side-table", "halden-floor-lamp", "moss-wool-throw"]}


def product(slug: str) -> dict[str, Any] | None:
    p = PRODUCTS.get(slug)
    return {**p, "slug": slug} if p else None


def in_category(category: str) -> list[dict[str, Any]]:
    return [{**p, "slug": s} for s, p in PRODUCTS.items() if p["category"] == category]


def search(q: str) -> list[dict[str, Any]]:
    words = q.lower().split()
    found = []
    for s, p in PRODUCTS.items():
        text = " ".join([p["name"], p["lede"], CATEGORIES[p["category"]], *p["options"]]).lower()
        if words and all(w in text for w in words):
            found.append({**p, "slug": s})
    return found


def pairs(slug: str) -> list[dict[str, Any]]:
    others = PAIRS.get(slug) or [s for s, p in PRODUCTS.items()
                                 if s != slug and p["category"] != PRODUCTS[slug]["category"]][:4]
    return [{**PRODUCTS[s], "slug": s} for s in others]
