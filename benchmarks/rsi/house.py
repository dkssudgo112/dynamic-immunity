"""Draft. Fictional companies with habits: which parameter roles an unchecked path involves is the same in all services of one company.

Every company draws its own habits, so what one company taught is wrong for another. No model and no network.
"""
import random
WORDS = {"reach": ("scope", "range", "reach", "coverage", "span"), "party": ("owner", "account", "tenant", "customer", "assignee"),
         "state": ("status", "stage", "phase", "condition", "progress"), "place": ("region", "site", "branch", "country", "depot"),
         "tier": ("level", "plan", "grade", "priority", "rank"), "time": ("period", "window", "quarter", "season", "interval"),
         "form": ("format", "view", "detail", "layout", "style"), "order": ("sort", "order_by", "direction", "arrange", "sequence"),
         "type": ("kind", "category", "type", "class", "channel")}
ROLES = tuple(WORDS)
VALUES = {"reach": ("own", "team", "all", "office", "division", "global"), "party": ("me", "north", "south", "acme", "guest", "partner"),
          "state": ("open", "draft", "closed", "archived", "pending", "final"), "place": ("east", "west", "harbor", "airport", "city", "remote"),
          "tier": ("basic", "gold", "extended", "staff", "trial", "premium"), "time": ("today", "week", "month", "year", "past", "future"),
          "form": ("brief", "full", "raw", "table", "csv", "summary"), "order": ("newest", "oldest", "name", "amount", "manual", "random"),
          "type": ("standard", "internal", "special", "bulk", "sample", "legacy")}
NOUNS = ("orders", "claims", "visits", "rooms", "parcels", "grades", "tickets", "leases", "samples", "budgets", "shifts", "permits", "stocks", "routes", "meters", "loans")


def law(company, sizes=(1, 2, 2, 3, 3)):
    rng, out = random.Random("house-law-%s" % company), []
    while len(out) < len(sizes):
        c = frozenset(rng.sample(ROLES, sizes[len(out)]))
        if not any(a <= c or c <= a for a in out):
            out.append(c)
    return out


def service(company, number, params=(6, 8), values=(2, 4), clauses=(2, 4), personas=(3, 5)):
    rng, habits = random.Random("house-%s-%s" % (company, number)), law(company)
    pages = []
    for noun in rng.sample(NOUNS, 3):
        while True:
            roles = rng.sample(ROLES, rng.randint(*params) if params[1] <= len(ROLES) else len(ROLES))
            fits = [h for h in habits if h <= set(roles)]
            if len(fits) >= 2:
                break
        names = {rng.choice(WORDS[role]): role for role in roles}
        offered = {n: rng.sample(VALUES[role], rng.randint(*values)) for n, role in names.items()}
        found, tries, wanted = [], 0, rng.randint(*clauses)
        while len(found) < wanted and tries < 200:
            tries += 1
            habit = rng.choice(fits)
            c = {n: rng.choice(offered[n]) for n, role in names.items() if role in habit}
            if len(c) == 1 and any(len(a) == 1 for a in found):
                continue
            if not any(a.items() <= c.items() or c.items() <= a.items() for a in found):
                found.append(c)
        people = [{"share": rng.uniform(.15, 1), "use": {n: rng.uniform(.25, .95) for n in offered},
                   "weight": {n: [rng.uniform(.05, 1) ** 2 for _ in v] for n, v in offered.items()}} for _ in range(rng.randint(*personas))]
        pages.append({"path": "/%s/list" % noun, "params": offered, "role": names, "clauses": found, "personas": people})
    return pages


def leaks(page, args):
    return any(all(args.get(k) == v for k, v in c.items()) for c in page["clauses"])


def normal(page, rng, count):
    rows = []
    for _ in range(400 * count):
        if len(rows) == count:
            break
        who = rng.choices(page["personas"], [p["share"] for p in page["personas"]])[0]
        args = {n: rng.choices(v, who["weight"][n])[0] for n, v in page["params"].items() if rng.random() < who["use"][n]}
        if args and not leaks(page, args):
            rows.append(args)
    return rows


def attack(page, rng, count, odds):
    rows = []
    for _ in range(count):
        c = rng.choices(page["clauses"], odds)[0]
        rows.append({**{n: rng.choice(v) for n, v in page["params"].items() if rng.random() < .4}, **c})
    return rows


def probe(page, rng, count, odds):
    rows = []
    for _ in range(400 * count):
        if len(rows) == count:
            break
        args = attack(page, rng, 1, odds)[0]
        for n in rng.sample(sorted(args), min(len(args), rng.randint(1, 2))):
            args[n] = rng.choice(page["params"][n])
        if not leaks(page, args):
            rows.append(args)
    return rows


def case(company, number, index, page, first=8, noise=4, known=40, watch=200, later=60, ordinary=200):
    rng = random.Random("house-case-%s-%s-%s" % (company, number, index))
    odds = [rng.uniform(.3, 1) for _ in page["clauses"]]
    denied = attack(page, rng, first, odds) + probe(page, rng, noise, odds)
    rng.shuffle(denied)
    # Later the intruder uses every way in, so what the first attack showed rarely counts as much as the rest.
    return {"page": page, "denied": denied, "normal": normal(page, rng, known), "watch": normal(page, rng, watch),
            "later": attack(page, rng, later, [1] * len(page["clauses"])), "ordinary": normal(page, rng, ordinary)}
