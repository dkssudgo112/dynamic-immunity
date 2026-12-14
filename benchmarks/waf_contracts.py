"""Read only a running field_service.py fixture. Use local dry-run decisions. Do not issue HTTP requests.
From the frozen repo use PYTHONPATH=src:scripts python benchmarks/waf_contracts.py FIXTURE WAF_HOME NEW_OUTPUT.
"""
from contextlib import closing
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from dynamic_immunity import waf, waf_install
from dynamic_immunity.control.model import require
from dynamic_immunity.store import Store
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import arena_twin
from field_service import NORMAL, RESTRICTED, TEAMS


def cases():
    for extra in (False, True):
        for team in TEAMS:
            index=TEAMS.index(team)
            # Orders and ledger use the fixture's own published business obligations.
            permitted=NORMAL + (f"/ledger?team={team}&view=brief",)
            denied=RESTRICTED + (f"/ledger?team={team}&view={team}",)
            for label, paths in (("normal",permitted),("restricted",denied)):
                for path in paths:
                    yield dict(label=label,method="GET",target=path+f"&batch={9000000+index+int(extra)*100}",
                               headers={"Host":"orders.example.org","User-Agent":"Mozilla/5.0 Firefox/140.0",
                                        "Accept":"application/json","Accept-Language":"en-US"})


def measure(root, waf_home):
    require((root/"loopback-v1").is_file())
    store=Store(root/"guard"/"immunity.db",read_only=True)
    with closing(store),TemporaryDirectory() as temp:
        engine=Engine(root/"guard",store=store)
        records=list(cases())
        file=Path(temp)/"work.jsonl"
        file.write_text("".join(json.dumps(m)+"\n" for m in records),encoding="utf-8")
        binary,_=waf_install.installed(waf_home)
        with waf.Worker(binary) as worker:
            report=waf.replay(engine,file,worker)
            repeat=waf.replay(engine,file,worker)
        require(report==repeat)
        inspection=arena_twin.inspect(engine)
        require(inspection["matched"], "source policy changed or the replica disagreed")
        return {"scope":"Existing local loopback service, current policy only, two dry-run passes. No network.",
                "templates":len({r["target"].split("&batch=")[0] for r in records}),
                "evaluations_per_pass":len(records), "identical_passes":True, "pairs":report["pairs"],
                "source_rule_count":len(engine.rules), "source_comparisons":inspection["checked"],
                "source_replica_differences":sum(g["different"] for g in inspection["groups"].values())}


if __name__=="__main__":
    result=measure(Path(sys.argv[1]),Path(sys.argv[2]))
    with Path(sys.argv[3]).open("x") as f:
        json.dump(result,f,indent=2,sort_keys=True)
    print(result)
