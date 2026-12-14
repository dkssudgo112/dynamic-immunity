"""Independent, stdlib-only audit of the frozen scores and ticket ordering, from prepared features.

Run from the repository root after the preparation steps in benchmarks/external/AUTH.md.
python benchmarks/external/independent_ranking.py WORK NEW_OUTPUT.json
The original input converter and per-account counts are shared. No DI modules, model interpreter,
network access or customer records are needed. This script never imports or executes candidate code.
"""
import collections
import gzip
import hashlib
import json
import math
from pathlib import Path
import sys

PUBLISHED = Path("benchmarks/results/access-review")
PERIODS = {"next":(30,48), "sparse":(48,69), "late":(69,90), "unlabelled":(90,174)}
SLOTS = [1,5,10,25,50,100]


def read(path):
    return json.loads(path.read_bytes())


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":")).encode()


def independent_candidate(x):
    # Independent arithmetic translation of the single locked AI finalist.
    origin = (x[23]>=40) + (x[21]>=30) + (x[22]>=60) + (x[20]>=40)
    fresh = sum(bool(x[i]) for i in (10,18,26,30))
    slack = 2*(x[1]<3) + (x[5]==0) + (x[19]<2)
    prior = x[6]!=0 and x[4]>=x[9]
    high = origin*3 + fresh*2 + slack*2 + prior
    return min(1000000, 10000*high + x[23]+x[21]+4*x[10]+(x[29]>>2))


def credit(scores):
    # Compute tied reciprocal ranks from bucket frequencies, without sorting account records.
    counts = collections.Counter(scores.values())
    position = 1
    points = {}
    for value in sorted(counts,reverse=True):
        n = counts[value]
        points[value] = 2*10**9 // (20 + 2*position + n - 1)
        position += n
    return {i:points[v] for i,v in scores.items()}


def check(root):
    folder = root/"replay"
    study = read(PUBLISHED/"frozen.json")
    first = study["turns"][0]["trials"][1]
    if first["key"] != "e813255517e4f91acb9146a20913730e8d8dfa4edba9c18d6f2c747f376e453b":
        raise ValueError("unexpected candidate")
    ref = read(PUBLISHED/"audit.json")
    fused = read(PUBLISHED/"fusion.json")
    lookup = dict(line.split("\t") for line in (folder/"accounts.tsv").read_text().splitlines())
    truth = collections.defaultdict(set)
    with gzip.open(root/"source/redteam.txt.gz","rt") as stream:
        for line in stream:
            t,key,_,_ = line.strip().split(",")
            truth[(int(t)-1)//28800].add(int(lookup[key]) if key in lookup else key)
    names = ("rarity","learned","fused")
    queues = {(p,m):hashlib.sha256() for p in PERIODS for m in names}
    persons = {m:set() for m in names}
    found = {m:{k:set() for k in SLOTS} for m in names}
    selected = {m:{k:0 for k in SLOTS} for m in names}
    marked = set()
    counter = [collections.Counter() for _ in range(32)]
    retained = collections.deque()
    for t in range(174):
        rows = read(folder/("dev" if t<30 else "audit")/f"{t}.json")
        if t>=30:
            period=next(p for p,(l,r) in PERIODS.items() if l<=t<r)
            weights = [[-round(10000*math.log2(count[c]+1)) for c in range(256)] for count in counter]
            control, model, tie = {},{},{}
            for actor,saved,x in rows:
                s=sum(weights[j][v] for j,v in enumerate(x))
                if s!=saved:
                    raise ValueError("historical histogram mismatch")
                control[actor]=s
                model[actor]=independent_candidate(x)
                tie[actor]=int(hashlib.sha256(f"{t}/{actor}".encode()).hexdigest(),16)
            p1,p2=credit(control),credit(model)
            combo={a:p1[a]+p2[a] for a in control}
            for label,scores in zip(names,(control,model,combo)):
                order=sorted(scores,key=lambda a:(-scores[a],tie[a]))
                queues[period,label].update(hashlib.sha256(canonical([t,order[:10]])).digest())
                if t<90:
                    marked.update((t,a) for a in truth[t])
                    for k in SLOTS:
                        selected[label][k]+=len(order[:k])
                        found[label][k].update((t,a) for a in order[:k] if a in truth[t])
                    persons[label].update(order[:10])
        batch=[collections.Counter(c) for c in zip(*(row[2] for row in rows))]
        retained.append(batch)
        for h,v in zip(counter,batch): h.update(v)
        if len(retained)>21:
            for h,v in zip(counter,retained.popleft()): h.subtract(v)
    for (p,name),queue in queues.items():
        if name=="rarity": source=ref["periods"][p][name]
        else: source=fused["periods"][p][first["name"]][name]
        if source["queues"]!=queue.hexdigest():
            raise ValueError("different ordered top-ten queue")
    report={m:{"reviewed_at_10":selected[m][10],"distinct_reviewed_at_10":len(persons[m]),
               "marked_by_budget":{str(k):len(f) for k,f in found[m].items()},
               "distinct_marked_found_at_10":len({i for _,i in found[m][10]})} for m in names}
    report["study"]="Shared inputs, independently reimplemented scoring and ordering. Days 11-30 for counts."
    report["exact_queue_hashes"]=len(queues)
    report["shifts_verified"]=144
    report["marked_count"]=len(marked)
    report["distinct_marked"]=len({i for _,i in marked})
    return report


if __name__ == "__main__":
    answer=check(Path(sys.argv[1]))
    with Path(sys.argv[2]).open("x") as dest:
        json.dump(answer,dest,indent=2,sort_keys=True)
    print(json.dumps(answer,ensure_ascii=False))
