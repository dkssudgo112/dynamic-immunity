"""Local, static operator view. No embedded inputs, remote assets or actions."""
from html import escape

REASONS = {
    "insufficient_incident_subjects": "추가 정탐이 서로 다른 주체 2개에 미치지 못했습니다.",
    "insufficient_normal_controls": "대상 활동의 정상 대조 주체가 2개 미만입니다.",
    "new_false_positives": "확인된 정상 업무에 추가 경보가 발생했습니다.",
    "unreviewed_matches": "사후 판정이 없는 대상이 규칙과 일치했습니다.",
    "incomplete_coverage": "규칙에 해당한 사건에 도구 판정이 빠졌습니다.",
    "no_new_incident_subject": "학습에 없던 주체에서 추가 정탐이 없습니다.",
    "no_new_normal_control": "학습에 없던 주체의 정상 대조가 없습니다.",
}

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#192f43;font:16px/1.58
-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;word-break:keep-all;overflow-wrap:anywhere;
font-variant-numeric:tabular-nums}main{width:min(100%,980px);margin:auto;padding:28px 24px}
header,section{background:white;border:1px solid #dbe4ea;border-radius:15px;padding:22px 26px;margin-bottom:16px}
header{background:#142e43;color:white}h1,h2,p{margin:0}h1{font-size:clamp(23px,4vw,34px);margin:14px 0 4px}
h2{font-size:20px;margin-bottom:10px}small,footer{font-size:14px;color:#4f6274}header p{color:#d6e6ee}
.top{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;
font-size:13px;letter-spacing:.04em;color:#a1ddd7;font-weight:700}
.tag{background:#d4f5e7;color:#005c45;padding:4px 12px;border-radius:18px}.bad{color:#8f321a;background:#ffdfce}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:16px}
.metric{padding:14px 18px;border:1px solid #dbe4ea;border-radius:12px;background:white}
.metric b{display:block;font-size:30px;color:#076956}.metric.warn b{color:#a0371a}
.path{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:10px 0 12px}
.path code{background:#e6effb;border-radius:7px;padding:6px 10px;font-size:15px}
.path code:last-child{background:#cfefe9;color:#07574b}
table{width:100%;border-collapse:collapse;margin:10px 0;text-align:right;font-size:15px}th,td{padding:9px 8px;
border-bottom:1px solid #e2ebf0}th:first-child,td:first-child{text-align:left}thead{background:#f2f6fa}
ul{margin:8px 0 0;padding-left:22px}li{margin-top:4px}footer code{word-break:break-all}
@media (max-width: 660px){main{padding:12px}header,section{padding:16px}.metrics{grid-template-columns:1fr 1fr}
.metric{padding:10px}th,td{padding:7px 4px;font-size:13px}.path{gap:5px}.path code{font-size:13px}}
@media print{body{background:white}section,header,.metrics{break-inside:avoid}main{padding:0}header,header p,.top{color:#142e43;background:white}}
"""


def render(result):
    audit = result["audit"]
    stats, control = result["assessment"], result["local"]
    rule = result["rule"]
    failed = bool(stats["reasons"])
    verdict = "기각" if failed else "담당자 검토 대기"
    steps = " → ".join(f"<code>{escape(f)}</code>" for f in [*rule["after"], rule["when"]])
    messages = [REASONS[r] for r in stats["reasons"]] or ["별도 검증 조건을 충족했습니다. 운영 승인과 적용은 별도입니다."]
    reasons = "".join(f"<li>{s}</li>" for s in messages)
    metrics = (
        ("전체 도구 미탐", audit["confirmed_misses"]),
        ("추가 정탐", stats["added_hits"]),
        ("신규 오탐", stats["added_false_positives"]),
        ("기존 경보와 중복", stats["already_detected"]),
    )
    cards = "".join(
        f'<div class="metric {"warn" if i == 2 and n else ""}"><small>{k}</small><b>{n:,}</b></div>'
        for i, (k, n) in enumerate(metrics)
    )
    rows = "".join(
        f'<tr><th scope="row">{escape(name)}</th><td>{v["incidents_cleared"]:,}</td>'
        f'<td>{v["rescued_by_other"]:,}</td><td>{v["decisions"]["unknown"]:,}</td></tr>'
        for name, v in audit["tools"].items()
    )
    author = "로컬 기준" if result["author"] == "local" else "연구 프로필 " + escape(result["author"])
    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>보완 규칙 검토 · Dynamic Immunity</title><style>{STYLE}</style></head><body><main>
<header><div class="top">DYNAMIC IMMUNITY　/　GAPS <span class="tag {'bad' if failed else ''}">{verdict}</span></div>
<h1>기존 보안 도구가 놓친 사건</h1>
<p>별도 검증 기록 {audit['events']:,}건 · {author} · 오프라인 검토 전용</p></header>
<div class="metrics">{cards}</div>
<section><h2>제안한 경보 조건</h2><div class="path">{steps}</div>
<p>같은 주체에서 마지막 신호가 나타나기 전 {rule['within']}초 동안 각 선행 신호의 최근 발생 시각이
표시된 순서와 일치해야 합니다. 같은 초의 신호는 선후 관계로 인정하지 않습니다.</p><ul>{reasons}</ul></section>
<section><h2>기존 방어에 더한 효과</h2>
<table><thead><tr><th>방법</th><th>정탐</th><th>오탐</th></tr></thead><tbody>
<tr><th>기존 도구 합계</th><td>{result['baseline_hits']:,}</td><td>{result['baseline_false_positives']:,}</td></tr>
<tr><th>기존 + 제안 규칙</th><td>{result['combined_hits']:,}</td><td>{result['combined_false_positives']:,}</td></tr>
<tr><th>기존 + 로컬 비교 규칙</th><td>{result['baseline_hits'] + control['added_hits']:,}</td>
<td>{result['baseline_false_positives'] + control['added_false_positives']:,}</td></tr></tbody></table>
<p>제안만 잡은 위험 {result['proposed_only']:,}건 · 로컬 비교 규칙만 잡은 위험 {result['local_only']:,}건</p>
<small>추가 정탐 주체 {stats['subjects']:,}개 중 새 주체 {stats['new_subjects']:,}개 · 대상 활동 정상 대조
{stats['normal_controls']:,}개 주체 · 규칙에 해당한 판정 미완료 {stats['unreviewed_matches']:,}건 ·
도구 근거 부족 {stats['incomplete_matches']:,}건</small></section>
<section><h2>도구별 대조</h2>
<table><thead><tr><th>도구</th><th>개별 미탐</th><th>타 도구 탐지</th><th>판정 누락</th></tr></thead>
<tbody>{rows}</tbody></table><small>여러 도구가 탐지한 사건은 한 번만 셉니다. 적용 대상 도구의 판정이
빠진 위험 {audit['baseline']['unresolved']['incident']:,}건은 전체 미탐에서 제외했습니다.</small></section>
<footer>검증은 과거 자료에 대한 재생입니다. 기존 경보나 차단 정책은 변경되지 않았습니다.<br>
후보 지문　<code>{escape(result['candidate'])}</code><br>
검증 지문　<code>{escape(result['evidence'])}</code></footer></main></body></html>"""
