"""Check frozen model ancestry, review budgets, overlap arithmetic and timing evidence without external data."""
from auth_fusion import proposals
from auth_study import AUDIT, BASE, TURNS, K, all_trials, lineage
from dynamic_immunity.waf import CELLS
from prospective import WEB_AUDIT, PARENTS, digest, load, require


def metric(row):
    keys = ("1","5","10")
    n = row["marked"]
    require(0 <= row["hits"] <= min(n,row["reviewed"]) and row["reviewed"] <= row["candidates"])
    require(sum(day[0] for day in row["by_day"].values()) == n)
    k = [row["expected"][key] for key in keys]
    require(0 <= k[0] <= k[1] <= k[2] <= n)
    require(len(bytes.fromhex(row["queues"])) == 32)
    if n:
        fractions = [hits/total for total,hits in row["by_day"].values() if total]
        expected = (sum(k)/n + sum(fractions)/len(fractions))/4
        require(abs(row["utility"]-expected) < 0.000001)
    else:
        require("utility" not in row)


def access():
    directory = PARENTS / "access-review"
    state, audit, extra = [load(directory/f"{k}.json") for k in ("frozen","audit","fusion")]
    require(len(state["turns"]) == TURNS and lineage(state) == audit["selection"])
    require(proposals(state) == extra["selection"])
    require(digest(state) == extra["study"] == audit["development"])
    require(audit["audit"] == extra["audit"] and set(audit["periods"]) == set(extra["periods"]) == AUDIT.keys())
    require(audit["audit"]["markers"]+state["development"]["markers"] == 749)
    require(audit["archive"]["rows"] == 1051430459 and audit["archive"]["last"] == 173)
    for row in all_trials(state):
        metric(row["metrics"])
    for k in set(extra["selection"]):
        original = next(r["metrics"] for r in all_trials(state) if r["name"] == k)
        require(extra["dev"][k]["learned"] == {key:v for key,v in original.items() if key!="means_x10"})
        metric(extra["dev"][k]["fused"])
    for name,(lo,hi) in AUDIT.items():
        results = audit["periods"][name]
        require(results.keys() == set(BASE) | set(audit["selection"]))
        combined = extra["periods"][name]
        require(combined.keys() == set(extra["selection"]))
        for row in [*results.values(),*(m for r in combined.values() for m in r.values())]:
            require(row["reviewed"] == 3*K*(hi-lo+1))
            require(row["by_day"].keys() == set(map(str,range(lo,hi+1))))
            require(row["candidates"] == results["rarity"]["candidates"])
            require(row["marked"] == results["rarity"]["marked"])
            metric(row)
    for field, key in (("candidates","account_shifts"),("marked","marked_shifts")):
        require(sum(r["rarity"][field] for r in audit["periods"].values()) == audit["audit"][key])
    independent = load(directory/"independent.json")
    require(independent["shifts_verified"] == audit["audit"]["windows"])
    require(independent["marked_count"] == audit["audit"]["marked_shifts"])
    require(independent["exact_queue_hashes"] == 3 * len(AUDIT))
    finalist = extra["selection"][-1]
    for method in ("rarity","learned","fused"):
        totals = [audit["periods"][k]["rarity"] if method=="rarity" else extra["periods"][k][finalist][method]
                  for k in AUDIT if k!="unlabelled"]
        require(independent[method]["marked_by_budget"]["10"] == sum(v["hits"] for v in totals))
        require(independent[method]["reviewed_at_10"] == sum(v["reviewed"] for v in totals))


def paired():
    path = PARENTS / "waf"
    fixture = load(path/"fixture.json")
    require(fixture["identical_passes"] and fixture["source_replica_differences"] == 0)
    require(sum(row["total"] for row in fixture["pairs"].values()) == fixture["evaluations_per_pass"])
    guarded = load(PARENTS / "prospective/web-guarded.json")["sites"]
    solo = load(PARENTS / "prospective/web-extension.json")["sites"]
    for site in WEB_AUDIT:
        result = load(path / f"{site}.json")
        require(len(bytes.fromhex(result["ordered_decisions"])) == 32)
        base = result["counts"]["base"]
        for name, expected in (("base", None), ("guarded", guarded[site]["guarded"]), ("extension",solo[site])):
            panel = result["counts"][name]
            require(sum(v["total"] for v in panel.values()) == result["cases"] and not panel["unknown"]["total"])
            for label, field, change in (("restricted","blocked","gained"),("normal","cost","new_cost")):
                row = panel[label]
                require(row["total"] == sum(row[k] for k in CELLS) and all(type(x) is int and x>=0 for x in row.values()))
                require(row["both"]+row["waf_only"] == base[label]["both"]+base[label]["waf_only"])
                require(row["total"] == base[label]["total"])
                # Framing is identical within the paired replay. DI counts must also agree with the prior study.
                require(row["both"]+row["immunity_only"] == guarded[site]["guarded"]["metrics"][field]
                        + (expected["metrics"][change] if expected else 0))
    for prefix in ("edge","batch"):
        for run in load(path / f"{prefix}-loopback.json"):
            for channel in ("observation","edge_observation"):
                row = run[channel]
                n = run["rounds"]*run["requests_per_round"]+run["warmup_per_arm"]
                require(row["counts"]["received"] == n == row["pairs"]["total"] + row["counts"]["queue_full"])


if __name__ == "__main__":
    access()
    paired()
    print("Verified recorded access study and paired WAF counts. No external dataset download.")
