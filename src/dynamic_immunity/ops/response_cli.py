"""Operator-facing incident correlation and qualification. No direct deploy verb."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from .. import config
from ..control.model import require
from ..engine import Engine
from ..feeds.response import news_ids
from ..outbox import Outbox
from . import response


def register(parser):
    commands = parser.add_subparsers(dest="task", required=True)
    for name, help_text in (("scan", "check registered runtime versions and correlate local evidence"),
                            ("prepare", "test pinned updates before requesting approval")):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("name", nargs="?", help="registered plan, default all response plans")
        cmd.add_argument("--news", help="filter by bulletin IDs from a UTF-8 file, or - for stdin")
    status = commands.add_parser("status", help="show the case, approval and deployment result")
    status.add_argument("name")
    status.add_argument("--case", help="look up an earlier incident by its full reference")
    status.add_argument("--html", type=Path, help="write a local incident summary to a new file")
    demo = commands.add_parser("demo", help="create a standalone synthetic home with no external channels")
    demo.add_argument("directory", type=Path)
    demo.add_argument("--fail-health", action="store_true", help="simulate a post-deploy health failure")


def focus(path):
    if path is None:
        return ()
    if path == "-":
        return news_ids(sys.stdin.buffer.read(262145))
    with Path(path).open("rb") as stream:
        return news_ids(stream.read(262145))


def run(args):
    try:
        if args.task == "demo":
            from ..demo.response import create
            data = create(args.directory, args.fail_health)
        else:
            home = Path(args.home) if args.home else config.find_home()
            require((home / "config.json").is_file(), "initialize an authorized home first")
            ids = focus(getattr(args, "news", None))
            engine = Engine.open(home)
            with closing(engine.store):
                outbox = Outbox(home, engine.config, engine.store, clock=engine.clock)
                if args.task == "status":
                    data = response.status(engine, outbox, args.name, args.case)
                    if args.html:
                        from ..control.gaps import write_new
                        require("case" in data, "no confirmed incident to export")
                        write_new(args.html, render(data).encode("utf-8"))
                else:
                    data = response.run(engine, outbox, name=args.name, focus=ids, prepare=args.task == "prepare")
                    require(data["results"], "no response plans configured")
    except (*response.FAILURES, sqlite3.Error) as exc:
        print("Response unavailable: " + response._reason(exc), file=sys.stderr)
        return 2
    print(json.dumps(data, ensure_ascii=True, indent=2))
    ok = {"matched", "no_confirmed_match", "awaiting_approval", "approved", "deployed"}
    return int(any(row["state"] not in ok for row in data.get("results", [])))

def render(row):
    """A read-only case snapshot. No bulletin text, command lines or event references."""
    from html import escape

    def show(value):
        return escape(str(value)) if value is not None else "미확인"

    case = row["case"]
    tools, source = case["detections"], case["source"]
    proof, outcome = row.get("qualification", {}), row.get("outcome", {})
    labels = {
        "matched": "권고 일치", "awaiting_artifact": "배포물 준비 대기", "qualifying": "격리 검증 중",
        "qualification_failed": "사전 시험 실패", "awaiting_approval": "관리자 승인 대기",
        "approved": "실행 대기", "denied": "승인 거부", "expired": "승인 만료", "deployed": "배포 확인",
        "recovered": "이전 버전 복구 확인", "recovery_unconfirmed": "복구 미확인",
        "deployment_refused": "배포 거부", "deployment_uncertain": "배포 결과 미확인",
        "target_unconfirmed": "후보 버전 미확인", "fix_unconfirmed": "수정 버전 미확인",
        "incident_response_required": "공급망 사고 조사 필요", "exposure_unconfirmed": "노출 범위 미확인",
    }
    state = row["state"]
    good = state == "deployed"
    result = labels.get(state, state)
    findings = " · ".join(
        f"파일 {show(r['file_number'])}번 {show(r['line'])}행 / {show(r['cwe'])} / {show(r['severity'])}"
        for r in source["findings"]) or "연결된 검토 항목 없음"
    by_tool = " · ".join(f"{show(k)} {show(n)}건" for k, n in tools.get("tools", {}).items())
    cards = "".join(f"<div><small>{k}</small><b>{show(tools.get(v))}</b></div>" for k, v in (
        ("연결된 활동", "events"), ("기존 정탐", "detected"), ("확인된 미탐", "missed"), ("판정 누락 위험", "unresolved")))
    check = "통과" if proof else show(row.get("reason", "통과 기록 없음"))
    verified = "통과" if outcome.get("verified") else "실패" if "exit_code" in outcome else "실행 전"
    recovery = ("복구 확인" if outcome.get("recovered") else
                "복구 미확인" if "rolled_back" in outcome else "시도 없음")
    last = row.get("last_scan", {}).get("state") if row.get("last_scan") else None
    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>보안 업데이트 사건 · {show(case['service'])}</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#eef2f6;color:#152f42;font:16px/1.65 -apple-system,
BlinkMacSystemFont,sans-serif;word-break:keep-all;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}}
main{{max-width:920px;margin:auto;padding:26px 18px}}header,section,.cards div{{border:1px solid #d7e3ec;
background:#fff;padding:20px 24px;border-radius:14px}}header{{background:#12344b;color:#fff}}
header div{{color:#a7ded9;font-size:13px;font-weight:700}}strong{{display:inline-block;margin-top:12px;
padding:4px 12px;border-radius:7px;background:{'#cbf2df' if good else '#ffe3c9'};color:{'#03564a' if good else '#803607'}}}
h1,h2,p{{margin:0}}h1{{font-size:26px;margin:10px 0}}h2{{font-size:19px;margin-bottom:8px}}
section,.cards,footer{{margin-top:14px}}.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}}
b{{display:block;font-size:26px;color:#006c66}}small,footer{{color:#4a6273;font-size:14px}}
li{{padding:5px}}ol{{padding-left:24px;margin:0}}code{{word-break:break-all}}
@media (max-width: 640px){{main{{padding:12px}}.cards{{grid-template-columns:1fr 1fr}}
header,section,.cards div{{padding:14px}}h1{{font-size:21px}}}}
</style></head><body><main>
<header><div>DYNAMIC IMMUNITY　/　RESPONSE　·　{show(case['service'])}</div>
<h1>{show(case['package'])}　{show(case['version'])} → {show(case['target'])}</h1>
<p>{show(' · '.join(case['ids']))}</p><strong>{show(result)}</strong></header>
<section><h2>영향 범위</h2><p>운영 노출　{show(case['exposure'])} · 권고 출처　{show(case['origin'])}</p>
<p>소스 검토　{findings}</p><small>파일 번호는 등록한 프로젝트 파일 순서입니다.
권고와 소스 검토의 연관성만으로 침해를 확정할 수 없습니다.</small></section>
<div class="cards">{cards}</div>
<section><h2>기존 보안 도구</h2><p>{by_tool or "연결된 판정 없음"}</p>
<small>개별 도구의 경보·차단 수에는 중복이 있을 수 있습니다. 전체 미탐은 사후 위험 판정과 각 도구의 통과 기록으로 확인합니다.</small></section>
<section><h2>검증 및 승인 기록</h2><ol>
<li>호환성 · 격리 업데이트 · 의존성 검사 · 독립 시험　{check}</li>
<li>관리자 결정　{show(row.get('decision'))}　{show(row.get('approval', ''))}</li>
<li>배포 검사　{verified} · 성공 {show(outcome.get('checks', 0))}회</li>
<li>자동 복구　{recovery}</li></ol></section>
<footer>마지막 조회 상태　{show(last)} · 조회 실패 시 이전 확인 기록을 유지합니다.<br>
사건　<code>{show(case['case'])}</code><br>검증된 배포물　<code>{show(proof.get('artifact'))}</code>
<br>조회 전용 사본입니다. 승인과 배포는 실행되지 않습니다.</footer></main></body></html>"""
