"""Offline selection. Keep coverage checks outside the learner and never emit an approval."""
from __future__ import annotations

from ..immune.correction import FIELDS, Policy, limits, projection
from ..immune.corroboration import project
from ..immune.selection import MAX_BANK, MAX_CHOICES, METRICS, Selection, validate_method
from .model import HEX, digest, exact, require

FORMAT = "di.selection-study.v1"


def validate(plan):
    exact(plan, ("format", "bank", "rounds", "catalog"))
    require(plan["format"] == FORMAT)
    bank, steps, catalog = plan["bank"], plan["rounds"], plan["catalog"]
    require(type(bank) is list and 1 <= len(bank) <= MAX_BANK)
    for bits in bank:
        projection(bits)
    require(type(steps) is list and len(steps) <= 4)
    require((type(catalog) is str and HEX.fullmatch(catalog)) if steps else catalog is None)
    for step in steps:
        exact(step, ("method", "votes", "reveal"))
        method, votes = step["method"], step["votes"]
        require(type(step["reveal"]) is int and 0 <= step["reveal"] <= 3)
        require(type(votes) is list and len(votes) <= 3)
        require(all(type(i) is int and 0 <= i < MAX_CHOICES for i in votes) and len(set(votes)) == len(votes))
        if type(method) is dict:
            validate_method(method)
        else:
            require(method in ("volume", "replication") and not votes)
    return plan


class Coverage:
    """Accept only observation vectors, no labels for the candidates being checked."""
    def __init__(self, history):
        self.parent = history.template
        self.inputs = set(history.inputs)
        self.values = []

    def attach(self, audit):
        require(audit.version == self.parent and not audit.graded)
        audit.sink = self.observe

    def observe(self, line, actor, time, proof, grade, stamp):
        require(stamp is None and grade == "unreviewed" and len(self.values) < 50_000)
        self.values.append(proof.values)

    def finish(self, fingerprint, first, last):
        require(fingerprint not in self.inputs, "repeated input")
        self.inputs.add(fingerprint)


def coverage(lab, values):
    """Count distinct possible decision changes without returning a candidate or a ranking."""
    base = Policy(lab.lab.stages, [])
    groups = {}
    for i, v in enumerate(values):
        if v[16] or v[22]:
            groups.setdefault(base.origin(v), []).append(i)
    signatures, touched = set(), set()
    active = 0
    for c in lab.choices.values():
        if len(c.sources) < 2:
            continue
        matches = [i for i in groups.get(c.cell[:2], ()) if project(values[i], c.bits) == c.cell[2]]
        if matches:
            signatures.add(digest(matches))
            active += 1
            touched.update(matches)
    return dict(rows=len(values), with_reference=sum(map(len, groups.values())), reachable=len(touched),
                active_conditions=active, options=len(signatures))


def select(history, plan, check=None):
    lab = Selection(history.rows, history.stages, plan["bank"])
    menu = [dict(index=i, metrics=lab.feature(i, ())) for i, c in lab.choices.items() if len(c.sources) >= 2]
    identifiers = {entry["index"] for entry in menu}
    # Bind local votes to the exact observations and decisions, including excluded and pending records.
    catalog = digest([FORMAT, history.template, sorted(v.hex() for v in history.inputs), history.pending,
                      [vars(r) for r in history.rows], plan["bank"], METRICS, menu, lab.edits(sorted(identifiers))])
    normal = sum(r.verdict == 0 for r in history.rows)
    unknown = sum(r.verdict == 2 for r in history.rows)
    report = dict(mode="offline_selection", parent=history.template, records=len(history.inputs),
                  rows=len(history.rows), pending=history.pending, normal=normal, unknown=unknown,
                  before=limits(lab.rows, lab.lab.active), catalog=catalog, metrics=list(METRICS), preflight=lab.info)
    if not plan["rounds"]:
        options = lab.info["options"]
        if check is not None:
            report["coverage"] = coverage(lab, check.values)
            options = min(options, report["coverage"]["options"])
        return dict(report, state="insufficient_choices" if options < 2 else "preflight_only", menu=menu)
    require(check is None and plan["catalog"] == catalog, "stale candidate catalog")
    path, audits = (), []
    for step in plan["rounds"]:
        require(identifiers.issuperset(step["votes"]))
        path, audit = lab.select(path, step["method"], step["votes"], reveal=step["reveal"])
        audits.append(audit)
    after = limits(lab.rows, lab.decisions(path))
    state = ("insufficient_choices" if lab.info["options"] < 2 else "incomplete" if unknown else
             "no_normal_examples" if not normal else "no_corrections" if not path else
             "normal_warning" if after["normal"] else "independent_validation_required")
    report.update(state=state, after=after, rounds=audits)
    if path:
        report["policy"] = dict(format="di.corroboration.v3", fields=list(FIELDS), missing_action=history.missing,
                                stages=history.stages, edits=lab.edits(path))
    return report
