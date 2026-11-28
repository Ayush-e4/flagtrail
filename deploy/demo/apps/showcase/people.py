"""The fictional people and companies in the showcase. None of them is real."""

from __future__ import annotations

# Coppervale business accounts: Flagsmith identities, with a tier trait.
_COMPANIES = [
    ("acct-whitfield", "Whitfield Design Co.", "business"),
    ("acct-hollis-grant", "Hollis & Grant LLP", "enterprise"),
    ("acct-northline", "Northline Supply Co.", "business"),
    ("acct-brightwater", "Brightwater Logistics", "enterprise"),
    ("acct-maple-forge", "Maple Forge Studio", "business"),
    ("acct-ridgeway", "Ridgeway Dental Group", "business"),
    ("acct-calder", "Calder Engineering", "enterprise"),
    ("acct-sutton-bloom", "Sutton & Bloom Florists", "business"),
    ("acct-oakline", "Oakline Builders", "business"),
    ("acct-harbor-lane", "Harbor Lane Bakery", "business"),
    ("acct-kestrel", "Kestrel Media", "business"),
    ("acct-pemberton", "Pemberton Freight", "enterprise"),
    ("acct-ashford", "Ashford Veterinary Clinic", "business"),
    ("acct-lindqvist", "Lindqvist Architects", "business"),
    ("acct-copperline", "Copperline Electric", "business"),
    ("acct-fairbanks", "Fairbanks Outdoor Co.", "business"),
    ("acct-graystone", "Graystone Property Mgmt.", "enterprise"),
    ("acct-mercer", "Mercer & Hale Accounting", "business"),
    ("acct-tidewater", "Tidewater Coffee Roasters", "business"),
    ("acct-wren", "Wren Botanicals", "business"),
    ("acct-halvorsen", "Halvorsen Marine", "business"),
    ("acct-bellamy", "Bellamy Event Rentals", "business"),
    ("acct-crestview", "Crestview Physical Therapy", "business"),
    ("acct-dunmore", "Dunmore Printing", "business"),
    ("acct-everly", "Everly Home Health", "business"),
    ("acct-foxglove", "Foxglove Interiors", "business"),
    ("acct-garrison", "Garrison Auto Body", "business"),
    ("acct-holloway", "Holloway Craft Brewing", "business"),
    ("acct-ironwood", "Ironwood Cabinetry", "business"),
    ("acct-juniper", "Juniper Learning Center", "business"),
    ("acct-kingsley", "Kingsley Landscaping", "business"),
    ("acct-larkspur", "Larkspur Yoga", "business"),
    ("acct-millbrook", "Millbrook Hardware", "business"),
    ("acct-norwood", "Norwood Legal Services", "enterprise"),
    ("acct-oriel", "Oriel Optometry", "business"),
    ("acct-prescott", "Prescott Roofing", "business"),
    ("acct-quarry", "Quarry Hill Winery", "business"),
    ("acct-redfern", "Redfern Analytics", "business"),
    ("acct-stillwater", "Stillwater Pediatrics", "business"),
    ("acct-thornton", "Thornton Machine Works", "business"),
]
ACCOUNTS = [{"id": i, "company": c, "tier": t} for i, c, t in _COMPANIES]

# The account signed in to Coppervale in the demo, and its finance lead.
WHITFIELD = ACCOUNTS[0]
FINANCE_LEAD = "Michael Brooks"

# Pinewick shoppers: Flagsmith identities, with a city trait.
_SHOPPERS = [
    ("olivia-bennett", "Olivia Bennett", "Austin, TX"),
    ("ryan-cooper", "Ryan Cooper", "Denver, CO"),
    ("emma-hayes", "Emma Hayes", "Portland, OR"),
    ("jack-sullivan", "Jack Sullivan", "Boston, MA"),
    ("ava-morgan", "Ava Morgan", "Charlotte, NC"),
    ("noah-parker", "Noah Parker", "Columbus, OH"),
    ("grace-turner", "Grace Turner", "Nashville, TN"),
    ("liam-foster", "Liam Foster", "Minneapolis, MN"),
    ("chloe-ward", "Chloe Ward", "San Diego, CA"),
    ("ethan-brooks", "Ethan Brooks", "Raleigh, NC"),
    ("sophie-reed", "Sophie Reed", "Madison, WI"),
    ("lucas-gray", "Lucas Gray", "Phoenix, AZ"),
    ("lily-hughes", "Lily Hughes", "Savannah, GA"),
    ("mason-price", "Mason Price", "Kansas City, MO"),
    ("ella-russell", "Ella Russell", "Pittsburgh, PA"),
    ("henry-coleman", "Henry Coleman", "Richmond, VA"),
    ("zoe-jenkins", "Zoe Jenkins", "Salt Lake City, UT"),
    ("owen-perry", "Owen Perry", "Boise, ID"),
    ("mia-powell", "Mia Powell", "Tampa, FL"),
    ("caleb-long", "Caleb Long", "Omaha, NE"),
    ("hannah-patterson", "Hannah Patterson", "Louisville, KY"),
    ("isaac-howard", "Isaac Howard", "Sacramento, CA"),
    ("abigail-ross", "Abigail Ross", "Albuquerque, NM"),
    ("wyatt-butler", "Wyatt Butler", "Tulsa, OK"),
    ("amelia-barnes", "Amelia Barnes", "Burlington, VT"),
    ("connor-fisher", "Connor Fisher", "Spokane, WA"),
    ("natalie-henderson", "Natalie Henderson", "Asheville, NC"),
    ("dylan-simmons", "Dylan Simmons", "Milwaukee, WI"),
    ("audrey-graham", "Audrey Graham", "Charleston, SC"),
    ("julian-wallace", "Julian Wallace", "Ann Arbor, MI"),
]
SHOPPERS = [{"id": i, "name": n, "city": c} for i, n, c in _SHOPPERS]
SHOPPER = {s["id"]: s for s in SHOPPERS}
