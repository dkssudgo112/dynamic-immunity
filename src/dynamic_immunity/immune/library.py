"""Opt-in research retrieval. Only a finite set of public questions can leave a home."""

from __future__ import annotations

import hashlib
import http.client
import re
import secrets
import xml.etree.ElementTree as ET
from collections import Counter
from html.parser import HTMLParser
from itertools import combinations
from urllib.parse import quote, urlsplit

from .. import __version__, memory
from .program import check

DAY = 86400
LIMIT = 512 * 1024
KEY = "research_library"
TOPICS = {
    "workflow": "predictive process monitoring",
    "triage": "security alert triage",
    "sequence": "log anomaly detection",
    "context": "event correlation",
}
DOCS = {
    "evidence": "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertevidence-table",
    "timing": "https://opentelemetry.io/docs/specs/otel/logs/data-model/",
}
PAPERS = {"guide": "2407.09017", "prefix": "1712.04165", "encoding": "2008.10748"}
SOURCES = {
    **DOCS,
    **{k: "https://arxiv.org/abs/" + v for k, v in PAPERS.items()},
    **{
        k: "https://export.arxiv.org/api/query?search_query=" + quote('all:"' + q + '"') + "&max_results=5"
        for k, q in TOPICS.items()
    },
}
PLAN = {
    "triage": ("evidence", "guide", "triage"),
    "context": ("timing", "evidence", "context"),
    "workflow": ("prefix", "encoding", "workflow"),
    "sequence": ("timing", "sequence"),
}
# Canonical concepts form the trust boundary. Remote prose, document instructions,
# names, outbound links and private symbols are never returned to a researcher.
VOCAB = {
    "actor": ("account", "user", "identity", "principal"),
    "signal": ("alert", "event", "log record"),
    "evidence": ("evidence", "entity", "artifact", "entitytype"),
    "device": ("device", "host", "machine"),
    "mail": ("email", "mailbox", "message"),
    "file": ("file", "sha256"),
    "network": ("ip address", "url", "network"),
    "process": ("process", "processid"),
    "resource": ("resource", "application", "service"),
    "origin": ("source", "origin", "provider", "detector"),
    "event_time": ("timestamp", "event time"),
    "observed_time": ("observedtimestamp", "observed time", "collection time"),
    "sequence": ("sequence", "sequential", "ordering", "temporal"),
    "duration": ("time", "duration", "delay"),
    "frequency": ("frequency", "frequent", "count", "occurrence"),
    "diversity": ("type", "variety", "distinct"),
    "correlation": ("correlation", "relationship", "related", "association"),
    "stage": ("activity", "phase", "step", "prefix"),
    "outcome": ("outcome", "completion", "next event"),
    "stability": ("stability", "consistency", "reliability"),
    "novelty": ("novel", "anomaly", "anomalies", "rare"),
    "history": ("historical", "history", "context"),
    "classification": ("prediction", "classification", "triage"),
    "uncertainty": ("uncertainty", "confidence", "probability"),
    "drift": ("drift", "shift", "change"),
    "incident": ("incident", "investigation"),
    "precision": ("precision", "false positive"),
}
# Synthesize search expressions solely from a public vocabulary, never by interpolating
# free text from a study or model. One search is admitted per refresh.
for area, phrase in TOPICS.items():
    for concept, terms in VOCAB.items():
        expression = 'all:"' + phrase + '" AND all:"' + terms[0] + '"'
        SOURCES[area + "." + concept] = (
            "https://export.arxiv.org/api/query?search_query=" + quote(expression) + "&max_results=5"
        )
SEARCHES = set(SOURCES) - set(DOCS) - set(PAPERS)


def plan(topic, concept=None):
    check(topic in PLAN and (concept is None or concept in VOCAB))
    return PLAN[topic] if not concept else (*PLAN[topic][:-1], topic + "." + concept)


PATTERNS = {
    key: re.compile(r"(?<![a-z])(?:" + "|".join(re.escape(w) for w in words) + r")s?(?![a-z])", re.I)
    for key, words in VOCAB.items()
}


def fetch(name):
    # Direct HTTPS. Never forward ambient credentials, accept a redirect or follow a page link.
    path = urlsplit(SOURCES[name])
    conn = http.client.HTTPSConnection(path.hostname, timeout=8)
    try:
        conn.request(
            "GET",
            path.path + ("?" + path.query if path.query else ""),
            headers={"User-Agent": f"Dynamic-Immunity/{__version__} research-library", "Accept-Encoding": "identity"},
        )
        response = conn.getresponse()
        expected = ("application/atom+xml", "application/xml", "text/xml") if name in SEARCHES else ("text/html",)
        check(response.status == 200 and response.headers.get_content_type() in expected)
        check(response.getheader("Content-Encoding", "identity") == "identity")
        size = response.getheader("Content-Length")
        check(not size or 0 < int(size) <= LIMIT)
        body = response.read(LIMIT + 1)
        check(0 < len(body) <= LIMIT and (not size or int(size) == len(body)))
        return body
    finally:
        conn.close()


class Sections(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []
        self.parts = []
        self.hide = 0
        self.take = False

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script", "nav", "footer"):
            self.hide += 1
        if tag in ("p", "tr", "blockquote", "h1", "h2", "h3", "li"):
            self.take = True
            self.parts = []

    def handle_endtag(self, tag):
        if tag in ("style", "script", "nav", "footer"):
            self.hide = max(self.hide - 1, 0)
        if tag in ("p", "tr", "blockquote", "h1", "h2", "h3", "li"):
            if self.take and self.parts:
                self.lines.append(" ".join(self.parts)[:4096])
            self.take = False

    def handle_data(self, text):
        if self.take and not self.hide and len(self.parts) < 64:
            self.parts.append(text)


def extract(name, body):
    check(name in SOURCES and type(body) is bytes and 0 < len(body) <= LIMIT)
    text = body.decode("utf-8")
    if name in SEARCHES:
        check("<!" not in text)
        root = ET.fromstring(text)
        check(root.tag == "{http://www.w3.org/2005/Atom}feed")
        for entry in root.findall("{*}entry")[:5]:
            link = entry.findtext("{*}id", "")
            matched = re.fullmatch(r"https?://arxiv\.org/abs/([0-9]{4}\.[0-9]{4,5}(?:v[1-9][0-9]{0,2})?)", link)
            if matched:
                yield (
                    "https://arxiv.org/abs/" + matched[1],
                    [entry.findtext("{*}title", ""), entry.findtext("{*}summary", "")[:8192]],
                )
    else:
        parser = Sections()
        parser.feed(text)
        parser.close()
        yield SOURCES[name], parser.lines[:512]


def index(name, body):
    output = []
    for link, lines in extract(name, body):
        counts, links = Counter(), Counter()
        for line in lines:
            for sentence in re.split(r"[.?!]\s+", line):
                found = sorted(k for k, p in PATTERNS.items() if p.search(sentence))
                counts.update(found)
                links.update(combinations(found, 2))
        if counts:
            output.append(
                {
                    "url": link,
                    "concepts": sorted(counts),
                    "mentions": [
                        [a, b, n] for (a, b), n in sorted(links.items(), key=lambda p: (-p[1], p[0]))[:24]
                    ],
                }
            )
    check(output)
    return {"digest": hashlib.sha256(body).hexdigest(), "documents": output}


def configure(engine, enabled):
    with engine.store.atomic():
        cfg = engine.store.get(KEY, {})
        cfg.update(enabled=bool(enabled), generation=secrets.token_hex(12), lease=0)
        engine.store.put(KEY, cfg)
    return {"enabled": cfg["enabled"]}


def enabled(engine):
    return bool(engine.store.get(KEY, {}).get("enabled"))


def sync(engine, topic, *, concept=None, reader=fetch):
    """Refresh missing or week-old evidence. One worker and one search per topic per refresh."""
    sources = plan(topic, concept)
    query = sources[-1]
    store, now = engine.store, int(engine.clock())
    with store.atomic():
        cfg = store.get(KEY, {})
        if not cfg.get("enabled"):
            return {"skipped": "disabled"}
        if cfg.get("lease", 0) > now:
            return {"skipped": "busy"}
        catalog = cfg.get("sources", {})
        selected = [k for k in sources if catalog.get(k, {}).get("due", 0) <= now]
        if not selected:
            return {"skipped": "cached"}
        if query in selected and cfg.get("next_search", 0) > now:
            selected.remove(query)
        if not selected:
            return {"skipped": "rate limited"}
        ticket = secrets.token_hex(16)
        cfg.update(lease=now + 90, ticket=ticket)
        if query in selected:
            cfg["next_search"] = now + 4
        store.put(KEY, cfg)
    refreshed, failed = [], []
    for name in selected:
        if store.get(KEY, {}).get("ticket") != ticket or not enabled(engine):
            return {"skipped": "configuration changed"}
        old = catalog.get(name, {})
        try:
            found = index(name, reader(name))
            catalog[name] = {
                **found,
                "checked": now,
                "updated": now,
                "due": now + 7 * DAY,
                "revision": old.get("revision", 0) + int(found["digest"] != old.get("digest")),
            }
            refreshed.append(name)
        except (OSError, ValueError, OverflowError, AssertionError, ET.ParseError, http.client.HTTPException):
            catalog[name] = {**old, "checked": now, "due": now + 3600, "failed": True}
            failed.append(name)
    with store.atomic():
        current = store.get(KEY, {})
        if (
            not current.get("enabled")
            or current.get("generation") != cfg["generation"]
            or current.get("ticket") != ticket
        ):
            return {"skipped": "configuration changed"}
        specialized = sorted((k for k in catalog if "." in k), key=lambda k: catalog[k]["checked"])
        for old_key in specialized[:-16]:
            catalog.pop(old_key)
        current.update(sources=catalog, lease=0)
        store.put(KEY, current)
        memory.record(engine, "signal", topic, "library-sync", refreshed=refreshed, failed=failed)
    return {"refreshed": refreshed, "failed": failed}


def lookup(engine, topic, focus=(), *, concept=None):
    """Cite each relationship. Co-mentions are ideas, not verified causal claims."""
    sources = plan(topic, concept)
    cfg = engine.store.get(KEY, {})
    result = []
    if cfg.get("enabled"):
        for name in dict.fromkeys((*sources, *PLAN[topic])):
            source = cfg.get("sources", {}).get(name, {})
            if not source.get("documents") or engine.clock() - source["updated"] > 30 * DAY:
                continue
            for doc in source["documents"]:
                links = [v for v in doc["mentions"] if not focus or set(v[:2]).intersection(focus)]
                result.append(
                    {
                        "url": doc["url"],
                        "digest": source["digest"],
                        "stale": bool(source.get("failed")),
                        "concepts": doc["concepts"],
                        "co_mentions": links[:5],
                    }
                )
    return {"topic": topic, "documents": result}


def status(engine):
    cfg = engine.store.get(KEY, {})
    return {
        "enabled": bool(cfg.get("enabled")),
        "topics": list(PLAN),
        "sources": {k: {**v, "url": SOURCES[k]} for k, v in cfg.get("sources", {}).items()},
    }
