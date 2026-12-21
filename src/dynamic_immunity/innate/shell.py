"""Read the structure of a command line: which parts run, and which parts are only text.

One question is asked of it: does content that was fetched from somewhere else get executed in
this same step? ``curl ... | sh`` is the textbook spelling. The same thing is written as
``bash -c "$(curl ...)"``, ``source <(curl ...)``, ``curl -o f ... && sh f``, ``iwr ... | iex`` and
in many more ways, and the same characters appear harmlessly inside ``echo '...'``, a commit
message, a comment or a here-document that is written to a file. A pattern over the raw text cannot
tell these apart, so the command line is split the way a shell would split it.

This is not a shell. It knows quoting, comments, pipelines, command lists, command and process
substitution, redirections and here-documents for POSIX shells, and the corresponding rules of
PowerShell and cmd as far as this question needs them. Nothing is ever executed or expanded:
variables stay as written, and a file name is only compared with other file names on the same line.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_TEXT = 20000
MAX_DEPTH = 6

SHELLS = {"sh", "bash", "zsh", "ksh", "dash", "ash", "fish", "csh", "tcsh", "mksh"}
FETCHERS = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "aria2c", "fetch", "http",
            "https", "xh", "lwp-download", "lwp-request", "start-bitstransfer", "bitsadmin", "nc", "ncat", "netcat",
            "socat", "telnet"}
READERS = {"cat", "tac", "type", "get-content", "gc", "zcat", "gzcat", "bzcat", "xzcat"}
RUNNERS = {"docker", "podman", "nerdctl", "docker-compose", "kubectl", "oc", "chroot", "nsenter", "unshare", "watch",
           "flock", "script", "parallel", "find", "wsl", "toolbox", "distrobox", "flatpak", "systemd-run",
           "nix-shell", "firejail", "bwrap", "lxc", "multipass"}
STARTERS = {"start", "start-process", "saps", "invoke-item", "ii", "open", "xdg-open"}
PLAIN_WRAPPERS = {"nohup", "command", "exec", "builtin", "time", "setsid", "stdbuf", "nice", "ionice", "chronic",
                  "unbuffer", "caffeinate", "call", "busybox", "winpty", "noglob", "nocorrect"}
SUDO_VALUE_FLAGS = {"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D", "-R", "-T", "--user", "--group"}
XARGS_VALUE_FLAGS = {"-n", "-I", "-P", "-L", "-d", "-s", "-E", "-a", "-i"}
SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".js", ".mjs", ".ps1", ".cmd", ".bat", ".exe", ".com",
                   ".msi", ".out", ".bin", ".run", ".appimage", ".command", ".php", ".vbs", ".hta")
PS_VALUE_FLAGS = {"-executionpolicy", "-ep", "-ex", "-windowstyle", "-w", "-version", "-configurationname",
                  "-workingdirectory", "-wd", "-inputformat", "-outputformat", "-psconsolefile", "-settingsfile"}

_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_URL = re.compile(r"(?i)^(?:https?|ftp)://")
_ANY_URL = re.compile(r"(?i)\b(?:https?|ftp)://")
_PS_FETCH = re.compile(
    r"(?i)net\.webclient|downloadstring|downloaddata|downloadfile|net\.http\.httpclient|webrequest|restmethod"
    r"|bitstransfer|\b(?:iwr|irm|curl|wget)\b")
_NET = re.compile(
    r"(?i)urlopen|urllib|requests\.|httpx|http\.client|socket\.|\bfetch\s*\(|https?\.get|axios|\bgot\s*\("
    r"|open-uri|net::http|uri\.open|\blwp\b|http::tiny|io::socket|file_get_contents\s*\(\s*['\"]https?"
    r"|curl_exec|fsockopen|net\.webclient|downloadstring|invoke-webrequest|invoke-restmethod|xmlhttp")
_EVAL = {
    "python": re.compile(r"\b(?:exec|eval|execfile|compile)\s*\(|__import__\s*\("),
    "js": re.compile(r"\beval\b|\bnew\s+Function\b|\bvm\.run\w*|\bimport\s*\("),
    "ruby": re.compile(r"\b(?:eval|instance_eval|class_eval|load)\b"),
    "perl": re.compile(r"\beval\b"),
    "php": re.compile(r"\b(?:eval|assert|include|include_once|require|require_once)\b"),
}
_SPAWN = re.compile(
    r"(?i)\b(?:os\.system|os\.popen|subprocess|popen\d?|system|exec(?:sync|file|filesync)?|spawn(?:sync)?"
    r"|shell_exec|passthru|proc_open|child_process|getoutput|check_output|check_call)\b|%x[{(\[]")
_LITERAL = re.compile(r"""(["'])((?:\\.|(?!\1).)*)\1""", re.S)
_FETCH_WORD = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|nc|ncat)\b")
_PS_COMMAND = re.compile(
    r"(?i)^\s*(?:&\s*)?(?:(?:get|set|new|remove|invoke|start|stop|write|select|convertfrom|convertto|expand|test"
    r"|copy|move|out|add|import|export|foreach|where|read|clear|restart|resolve|register|unregister|enable|disable"
    r"|compress|measure|sort|format|join|split|update|install|uninstall|find|save|wait|receive|send|rename|group)"
    r"-[a-z]+\b|(?:iwr|irm|iex)\b|\$[a-z_]\w*\s*=|\.\\)")


def looks_like_powershell(command: str) -> bool:
    return bool(_PS_COMMAND.match(command))


@dataclass
class Word:
    text: str = ""                               # quotes removed, substitutions left out
    subs: list = field(default_factory=list)     # scripts run by $(...), `...` or a PowerShell (...)
    procs: list = field(default_factory=list)    # scripts run by <(...) or >(...)
    quoted: bool = False


@dataclass
class Simple:
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    heredocs: list[tuple[bool, str]] = field(default_factory=list)   # (body is literal, body)
    raw: str = ""


Script = list  # of pipelines, each a list of Simple


class _Parser:
    def __init__(self, text: str, ps: bool, depth: int) -> None:
        self.s = text[:MAX_TEXT]
        self.i = 0
        self.ps = ps
        self.depth = depth

    # ── pieces ────────────────────────────────────────────
    def _balanced(self, at: int) -> str:
        """Text between the parenthesis at ``at`` and its partner. Leaves ``self.i`` after the partner."""
        s, n, depth, j = self.s, len(self.s), 0, at
        while j < n:
            c = s[j]
            if (c == "\\" and not self.ps) or (c == "`" and self.ps):
                j += 2
                continue
            if c == "'":
                k = s.find("'", j + 1)
                j = n if k < 0 else k + 1
                continue
            if c == '"':
                j += 1
                while j < n and s[j] != '"':
                    j += 2 if (s[j] == "\\" and not self.ps) or (s[j] == "`" and self.ps) else 1
                j += 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    self.i = j + 1
                    return s[at + 1:j]
            j += 1
        self.i = n
        return s[at + 1:]

    def _backtick_end(self, at: int) -> int:
        s, n, j = self.s, len(self.s), at
        while j < n:
            if s[j] == "\\":
                j += 2
                continue
            if s[j] == "`":
                return j
            j += 1
        return n

    def _sub(self, inner: str) -> Script:
        return parse(inner, self.ps, self.depth + 1)

    def _double_quoted(self, word: Word) -> None:
        s, n = self.s, len(self.s)
        while self.i < n:
            c = s[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\" and not self.ps and self.i + 1 < n:
                nxt = s[self.i + 1]
                if nxt in '"\\$`':
                    word.text += nxt
                elif nxt != "\n":
                    word.text += "\\" + nxt
                self.i += 2
                continue
            if c == "`":
                if self.ps:
                    word.text += s[self.i + 1:self.i + 2]
                    self.i += 2
                    continue
                end = self._backtick_end(self.i + 1)
                inner = s[self.i + 1:end].replace("\\`", "`")
                self.i = end + 1
                word.subs.append(self._sub(inner))
                continue
            if c == "$" and s.startswith("$(", self.i) and not s.startswith("$((", self.i):
                word.subs.append(self._sub(self._balanced(self.i + 1)))
                continue
            word.text += c
            self.i += 1

    def _delimiter(self) -> tuple[str, bool]:
        s, n = self.s, len(self.s)
        while self.i < n and s[self.i] in " \t":
            self.i += 1
        text, literal = "", False
        while self.i < n and s[self.i] not in " \t\n;|&<>()":
            c = s[self.i]
            if c in "'\"":
                end = s.find(c, self.i + 1)
                end = n if end < 0 else end
                text += s[self.i + 1:end]
                literal = True
                self.i = end + 1
            elif c == "\\":
                text += s[self.i + 1:self.i + 2]
                literal = True
                self.i += 2
            else:
                text += c
                self.i += 1
        return text, literal

    def _heredocs(self, pending: list[tuple[Simple, str, bool, bool]]) -> None:
        s, n = self.s, len(self.s)
        for simple, delimiter, strip, literal in pending:
            lines: list[str] = []
            while self.i < n:
                end = s.find("\n", self.i)
                end = n if end < 0 else end
                line = s[self.i:end]
                self.i = min(n, end + 1)
                probe = line.rstrip("\r")
                if (probe.lstrip("\t") if strip else probe) == delimiter:
                    break
                lines.append(line.lstrip("\t") if strip else line)
            simple.heredocs.append((literal, "\n".join(lines)))

    # ── the command line ──────────────────────────────────
    def parse(self) -> Script:  # noqa: C901 - one state machine, kept in one place
        s, n = self.s, len(self.s)
        script: Script = []
        state = {"pipeline": [], "simple": Simple(), "word": None, "expect": None, "start": 0}
        pending: list[tuple[Simple, str, bool, bool]] = []

        def word() -> Word:
            if state["word"] is None:
                state["word"] = Word()
            return state["word"]

        def end_word() -> None:
            current = state["word"]
            if current is None:
                return
            if state["expect"] is not None:
                state["simple"].redirects.append((state["expect"], current))
                state["expect"] = None
            else:
                state["simple"].words.append(current)
            state["word"] = None

        def end_simple(at: int, width: int = 1) -> None:
            end_word()
            simple = state["simple"]
            if simple.words or simple.redirects or simple.heredocs:
                simple.raw = s[state["start"]:at]
                state["pipeline"].append(simple)
            state["simple"] = Simple()
            state["start"] = at + width

        def end_pipeline(at: int, width: int = 1) -> None:
            end_simple(at, width)
            if state["pipeline"]:
                script.append(state["pipeline"])
            state["pipeline"] = []

        while self.i < n:
            c = s[self.i]
            if c == "\n":
                end_pipeline(self.i)
                self.i += 1
                if pending:
                    self._heredocs(pending)
                    pending = []
                state["start"] = self.i
                continue
            if c in " \t\r":
                end_word()
                self.i += 1
                continue
            if c == "#" and state["word"] is None:
                end = s.find("\n", self.i)
                self.i = n if end < 0 else end
                continue
            if c == "\\" and not self.ps:
                if s.startswith("\\\n", self.i):
                    self.i += 2
                    continue
                word().text += s[self.i + 1:self.i + 2]
                self.i += 2
                continue
            if c == "`" and self.ps:
                word().text += s[self.i + 1:self.i + 2]
                self.i += 2
                continue
            if c == "'":
                end = s.find("'", self.i + 1)
                end = n if end < 0 else end
                current = word()
                current.text += s[self.i + 1:end]
                current.quoted = True
                self.i = end + 1
                continue
            if c == '"':
                current = word()
                current.quoted = True
                self.i += 1
                self._double_quoted(current)
                continue
            if c == "$" and not self.ps and s.startswith("$'", self.i):
                end = s.find("'", self.i + 2)
                end = n if end < 0 else end
                current = word()
                current.text += s[self.i + 2:end]
                current.quoted = True
                self.i = end + 1
                continue
            if c == "$" and not self.ps and (s.startswith("${IFS}", self.i) or (
                    s.startswith("$IFS", self.i) and not (s[self.i + 4:self.i + 5].isalnum() or s[self.i + 4:self.i + 5] == "_"))):
                end_word()                   # the field separator, written out: a space by another name
                self.i += 6 if s.startswith("${IFS}", self.i) else 4
                continue
            if c == "$" and s.startswith("$((", self.i) and not self.ps:
                end = s.find("))", self.i)
                end = n if end < 0 else end + 2
                word().text += s[self.i:end]
                self.i = end
                continue
            if c == "$" and s.startswith("${", self.i):
                end = s.find("}", self.i)
                end = n if end < 0 else end + 1
                word().text += s[self.i:end]
                self.i = end
                continue
            if c == "$" and s.startswith("$(", self.i):
                inner = self._balanced(self.i + 1)
                word().subs.append(self._sub(inner))
                continue
            if c == "`":
                end = self._backtick_end(self.i + 1)
                inner = s[self.i + 1:end].replace("\\`", "`")
                self.i = end + 1
                word().subs.append(self._sub(inner))
                continue
            if c in "<>" and s.startswith("(", self.i + 1) and not self.ps:
                inner = self._balanced(self.i + 1)
                word().procs.append(self._sub(inner))
                continue
            if c == "(":
                if self.ps:
                    current = state["word"]
                    if current is not None and not re.search(r"[.\]]|::", current.text):
                        end_word()
                    inner = self._balanced(self.i)
                    word().subs.append(self._sub(inner))
                    continue
                if state["word"] is None:
                    end_pipeline(self.i)
                    self.i += 1
                    continue
                state["word"].text += c
                self.i += 1
                continue
            if c == ")":
                current = state["word"]
                if current is not None and current.text.endswith("("):
                    current.text += c
                elif not self.ps:
                    end_pipeline(self.i)
                self.i += 1
                continue
            if c == "{" and state["word"] is None and (self.ps or self.i + 1 >= n or s[self.i + 1] in " \t\n"):
                if self.ps:
                    end_pipeline(self.i)
                self.i += 1
                continue
            if c == "}" and state["word"] is None:
                end_pipeline(self.i)
                self.i += 1
                continue
            if c == "|":
                if s.startswith("||", self.i):
                    end_pipeline(self.i, 2)
                    self.i += 2
                    continue
                width = 2 if s.startswith("|&", self.i) else 1
                end_simple(self.i, width)
                self.i += width
                continue
            if c == "&":
                if s.startswith("&&", self.i):
                    end_pipeline(self.i, 2)
                    self.i += 2
                    continue
                if s.startswith("&>", self.i):
                    end_word()
                    self.i += 3 if s.startswith("&>>", self.i) else 2
                    state["expect"] = ">"
                    continue
                if self.ps and state["word"] is None and not state["simple"].words:
                    self.i += 1          # the call operator
                    continue
                end_pipeline(self.i)
                self.i += 1
                continue
            if c == ";":
                end_pipeline(self.i)
                self.i += 1
                continue
            if c in "<>":
                current = state["word"]
                if current is not None and current.text.isdigit() and not current.quoted and not current.subs:
                    state["word"] = None     # a file descriptor number belongs to the operator
                else:
                    end_word()
                if s.startswith("<<<", self.i):
                    self.i += 3
                    state["expect"] = "<<<"
                    continue
                if s.startswith("<<", self.i) and not self.ps:
                    self.i += 2
                    strip = self.i < n and s[self.i] == "-"
                    self.i += 1 if strip else 0
                    delimiter, literal = self._delimiter()
                    if delimiter:
                        pending.append((state["simple"], delimiter, strip, literal))
                    continue
                op = c
                self.i += 1
                if self.i < n and s[self.i] == c:
                    op += c
                    self.i += 1
                if self.i < n and s[self.i] == "&":
                    j = self.i + 1
                    while j < n and (s[j].isdigit() or s[j] == "-"):
                        j += 1
                    if j > self.i + 1:
                        self.i = j
                        continue
                    self.i += 1
                if self.i < n and s[self.i] == "|":
                    self.i += 1
                state["expect"] = op
                continue
            word().text += c
            self.i += 1
        end_pipeline(n)
        return script


def parse(text: str, ps: bool = False, depth: int = 0) -> Script:
    """Split a command line into pipelines of simple commands. Never raises on odd input."""
    if depth > MAX_DEPTH or not text:
        return []
    return _Parser(text, ps, depth).parse()


# ── what a simple command is ──────────────────────────────────────────────────────────────────────
def program_name(text: str) -> str:
    base = text.strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    return base[:-4] if base.endswith(".exe") else base


def family_of(name: str) -> str:
    if name in SHELLS:
        return "shell"
    if re.fullmatch(r"(?:python|pypy)[\d.]*|py", name):
        return "python"
    if re.fullmatch(r"perl[\d.]*", name):
        return "perl"
    if re.fullmatch(r"ruby[\d.]*", name):
        return "ruby"
    if name in ("node", "nodejs", "deno", "bun"):
        return "js"
    if re.fullmatch(r"php[\d.]*", name):
        return "php"
    if name in ("powershell", "pwsh"):
        return "ps"
    if name in ("iex", "invoke-expression"):
        return "iex"
    if name in ("cmd", "eval", "su", "runuser"):
        return name if name in ("cmd", "eval") else "su"
    if name in ("source", "."):
        return "source"
    return ""


@dataclass
class Info:
    program: str = ""
    family: str = ""
    head: Word | None = None
    args: list[Word] = field(default_factory=list)
    xargs: bool = False
    kind: str = ""                      # "stdin": reads its program from standard input; "inline"; "file"
    code: list[Word] = field(default_factory=list)
    path: Word | None = None
    fetches: bool = False
    assigns: str = ""                   # name of a variable this command only assigns


def _unwrap(words: list[Word]) -> tuple[Word | None, list[Word], bool]:
    """Skip ``sudo``, ``env``, assignments and the like. Returns (program word, its arguments, via xargs)."""
    i, n, xargs = 0, len(words), False
    while i < n:
        text = words[i].text
        if _ASSIGN.match(text) and not words[i].quoted:
            i += 1
            continue
        name = program_name(text)
        if name in ("sudo", "doas"):
            i += 1
            while i < n and words[i].text.startswith("-"):
                i += 2 if words[i].text in SUDO_VALUE_FLAGS else 1
            continue
        if name == "env":
            i += 1
            while i < n and (words[i].text.startswith("-") or _ASSIGN.match(words[i].text)):
                i += 2 if words[i].text in ("-u", "--unset", "-C", "--chdir") else 1
            continue
        if name == "timeout":
            i += 1
            while i < n and words[i].text.startswith("-"):
                i += 2 if words[i].text in ("-s", "--signal", "-k", "--kill-after") else 1
            i += 1                       # the duration
            continue
        if name == "xargs":
            xargs = True
            i += 1
            while i < n and words[i].text.startswith("-"):
                i += 2 if words[i].text in XARGS_VALUE_FLAGS else 1
            continue
        if name in PLAIN_WRAPPERS:
            i += 1
            while i < n and words[i].text.startswith("-"):
                i += 2 if (name, words[i].text) in (("nice", "-n"), ("exec", "-a"), ("ionice", "-c")) else 1
            continue
        break
    if i >= n:
        return None, [], xargs
    return words[i], words[i + 1:], xargs


def _mode(family: str, name: str, args: list[Word]) -> tuple[str, list[Word], Word | None]:  # noqa: C901
    """Where an interpreter takes its program from: standard input, the command line, or a file."""
    texts = [a.text for a in args]
    n = len(args)
    if family in ("eval", "iex"):
        return ("inline", args, None) if args else (("stdin", [], None) if family == "iex" else ("", [], None))
    if family == "source":
        if not args:
            return "", [], None
        return ("stdin", [], None) if texts[0] in ("-", "/dev/stdin") else ("file", [], args[0])
    if family == "cmd":
        for i, text in enumerate(texts):
            if text.lower() in ("/c", "/k"):
                return "inline", args[i + 1:], None
        return "stdin", [], None
    if family == "ps":
        i = 0
        while i < n:
            low = texts[i].lower()
            if low in ("-c", "-command"):
                rest = args[i + 1:]
                return ("stdin", [], None) if rest and rest[0].text == "-" else ("inline", rest, None)
            if low in ("-e", "-ec", "-enc", "-encodedcommand"):
                decoded = _decode(texts[i + 1] if i + 1 < n else "", "utf-16-le")
                return "inline", [Word(text=decoded)], None
            if low in ("-f", "-file"):
                return ("file", [], args[i + 1]) if i + 1 < n else ("", [], None)
            if low == "-":
                return "stdin", [], None
            if low.startswith("-"):
                i += 2 if low in PS_VALUE_FLAGS else 1
                continue
            return "inline", args[i:], None
        return "stdin", [], None
    if family == "su":
        for i, text in enumerate(texts):
            if text in ("-c", "--command") and i + 1 < n:
                return "inline", [args[i + 1]], None
        return "", [], None
    if family == "shell":
        noexec, i = False, 0
        while i < n:
            text = texts[i]
            if text in ("-", "/dev/stdin"):
                break
            if text == "--":
                return ("file", [], args[i + 1]) if i + 1 < n else ("stdin", [], None)
            if text[:1] in "-+" and len(text) > 1:
                if text in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                    i += 2
                    continue
                if not text.startswith("--"):
                    if "c" in text[1:]:
                        return ("inline", [args[i + 1]], None) if i + 1 < n else ("", [], None)
                    if "n" in text[1:]:
                        noexec = True
                    if "s" in text[1:]:
                        break
                i += 1
                continue
            return "file", [], args[i]
        return ("", [], None) if noexec else ("stdin", [], None)
    # Script interpreters.
    i = 0
    while i < n:
        text = texts[i]
        if text in ("-", "/dev/stdin"):
            return "stdin", [], None
        if family == "python":
            if text == "-c":
                return ("inline", [args[i + 1]], None) if i + 1 < n else ("", [], None)
            if text == "-m":
                return "", [], None
            if text in ("-W", "-X"):
                i += 2
                continue
        elif family in ("perl", "ruby"):
            if re.fullmatch(r"-[A-Za-z0-9]*[eE]", text):
                return ("inline", [args[i + 1]], None) if i + 1 < n else ("", [], None)
            if re.match(r"-[A-Za-z0-9]*[eE].", text) and not text.startswith("--"):
                return "inline", [Word(text=text[text.lower().index("e") + 1:])], None
        elif family == "js":
            if text in ("-e", "--eval", "-p", "--print", "-pe"):
                return ("inline", [args[i + 1]], None) if i + 1 < n else ("", [], None)
            if text in ("-r", "--require", "--loader", "--import"):
                i += 2
                continue
            if name in ("deno", "bun") and not text.startswith("-"):
                if text == "eval":
                    return ("inline", [args[i + 1]], None) if i + 1 < n else ("", [], None)
                if text in ("run", "x"):
                    j = i + 1
                    while j < n and texts[j].startswith("-"):
                        j += 1
                    return ("file", [], args[j]) if j < n else ("", [], None)
                if text in ("test", "task", "install", "add", "fmt", "lint", "repl", "upgrade", "build"):
                    return "", [], None
        elif family == "php":
            if text == "-r":
                return ("inline", [args[i + 1]], None) if i + 1 < n else ("", [], None)
            if text == "-f":
                return ("file", [], args[i + 1]) if i + 1 < n else ("", [], None)
        if text.startswith("-"):
            i += 1
            continue
        return "file", [], args[i]
    return "stdin", [], None


def _decode(text: str, encoding: str = "utf-8") -> str:
    try:
        raw = base64.b64decode(text.strip() + "=" * (-len(text.strip()) % 4), validate=True)
        decoded = raw.decode(encoding)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""
    return decoded if decoded.isprintable() or "\n" in decoded else ""


def _joined(words: list[Word]) -> str:
    return " ".join(w.text for w in words)


def inspect(simple: Simple) -> Info:
    head, args, xargs = _unwrap(simple.words)
    info = Info(head=head, args=args, xargs=xargs)
    if head is None:
        # Only assignments: ``X=$(...)`` stores output, it does not run it.
        for word in simple.words:
            match = _ASSIGN.match(word.text)
            if match:
                info.assigns = match.group(0).rstrip("+=")
        return info
    info.program = program_name(head.text)
    if len(simple.words) > 2 and simple.words[1].text == "=" and head.text.startswith("$"):
        info.assigns = head.text.lstrip("$")          # PowerShell: $x = ...
        info.program, info.args = "", simple.words[2:]
        return info
    info.family = family_of(info.program)
    if info.family:
        info.kind, info.code, info.path = _mode(info.family, info.program, args)
    texts = [a.text.lower() for a in args]
    if info.program in FETCHERS or (info.program == "certutil" and any("urlcache" in t for t in texts)):
        info.fetches = True
    elif info.family in _EVAL and info.kind == "inline" and _NET.search(_joined(info.code)):
        info.fetches = True
    elif _PS_FETCH.search(head.text) or (head.subs and not head.text.strip(".") and _PS_FETCH.search(simple.raw)
                                         and re.search(r"(?i)new-object|\[net\.", simple.raw)):
        info.fetches = True
    return info


def _fetches(script: Script) -> bool:
    """Does anything in this script download?"""
    for pipeline in script:
        for simple in pipeline:
            if inspect(simple).fetches:
                return True
            for word in simple.words + [target for _, target in simple.redirects]:
                if any(_fetches(inner) for inner in word.subs + word.procs):
                    return True
    return False


def _url_path(url: str) -> str:
    try:
        return urlsplit(url).path
    except ValueError:      # not an address ``urlsplit`` accepts, such as ``http://[``
        return url.partition("?")[0]


def download_targets(info: Info) -> list[str]:  # noqa: C901
    """File names a download command writes, as far as the command line says."""
    args = [a.text for a in info.args]
    low = [a.lower() for a in args]
    remote = [posixpath.basename(_url_path(a)) or "index.html" for a in args if _URL.match(a)]
    out: list[str] = []
    program = info.program
    if program == "curl":
        for i, arg in enumerate(args):
            if arg in ("-o", "--output") or re.fullmatch(r"-[A-Za-z#]*o", arg):
                out += args[i + 1:i + 2]
            elif arg.startswith("--output="):
                out.append(arg.split("=", 1)[1])
            elif arg in ("--remote-name", "--remote-name-all") or (re.fullmatch(r"-[A-Za-z#]+", arg) and "O" in arg):
                out += remote
    elif program == "wget":
        named = False
        for i, arg in enumerate(args):
            match = re.fullmatch(r"-[A-Za-z]*O(.*)", arg)
            if match and not arg.startswith("--"):
                named = True
                target = match.group(1) or (args[i + 1] if i + 1 < len(args) else "")
                if target and target != "-":
                    out.append(target)
            elif arg.startswith("--output-document"):
                named = True
                target = arg.split("=", 1)[1] if "=" in arg else (args[i + 1] if i + 1 < len(args) else "")
                if target and target != "-":
                    out.append(target)
        if not named:
            out += remote
    elif program in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod"):
        out += [args[i + 1] for i, arg in enumerate(low) if arg.startswith("-outf") and i + 1 < len(args)]
    elif program == "start-bitstransfer":
        out += [args[i + 1] for i, arg in enumerate(low) if arg.startswith("-dest") and i + 1 < len(args)]
    elif program in ("certutil", "bitsadmin"):
        out += [arg for arg in args[-1:] if not _URL.match(arg) and not arg.startswith(("-", "/"))]
    elif program in ("aria2c", "http", "https", "xh"):
        named = [args[i + 1] for i, arg in enumerate(args) if arg in ("-o", "--out", "--output") and i + 1 < len(args)]
        out += named or (remote if program == "aria2c" or "--download" in args or "-d" in args else [])
    return out


def norm_path(path: str) -> str:
    text = path.strip().strip("\"'").replace("\\", "/").lower()
    while text.startswith("./"):
        text = text[2:]
    if not text or text.startswith("-") or _URL.match(text) or len(text) > 300:
        return ""
    return re.sub(r"/{2,}", "/", text)


def same_file(a: str, b: str) -> bool:
    """Two spellings of what is probably the same file. Errs towards "same"."""
    if not a or not b:
        return False
    if a == b or a.endswith("/" + b) or b.endswith("/" + a):
        return True
    return ("/" not in a or "/" not in b) and a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]


def _path_like(text: str) -> bool:
    low = text.lower()
    return bool(text) and ("/" in text or "\\" in text or low.endswith(SCRIPT_SUFFIXES)
                           or text[:1] in ".~%" or low.startswith("$env:"))


# ── the question ──────────────────────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    commands: list[tuple[str, list[str]]] = field(default_factory=list)
    remote_exec: bool = False
    why: str = ""
    downloads: list[str] = field(default_factory=list)    # files this command line downloads
    runs: list[str] = field(default_factory=list)         # files this command line runs
    writes: list[str] = field(default_factory=list)       # destinations, excluding plain reads and quoted prose
    tainted: set = field(default_factory=set)             # variables that hold downloaded content
    plain: dict = field(default_factory=dict)             # variables that hold a literal, such as F=curl

    def flag(self, why: str) -> None:
        if not self.remote_exec:
            self.remote_exec, self.why = True, why

    def downloaded(self, path: str) -> None:
        text = norm_path(path)
        if text and text not in ("/dev/null", "nul", "$null") and text not in self.downloads and len(self.downloads) < 12:
            self.downloads.append(text)

    def ran(self, path: str) -> None:
        text = norm_path(path)
        if not text:
            return
        if any(same_file(text, known) for known in self.downloads):
            self.flag("a file is downloaded and run in the same step")
        if text not in self.runs and len(self.runs) < 12:
            self.runs.append(text)


def scan(command: str, *, ps: bool = False) -> Finding:
    """Does this command line execute content it fetches, and which files does it download or run?"""
    finding = Finding()
    _script(parse(command, ps), finding, ps, 0)
    return finding


def _carries(word: Word, finding: Finding) -> bool:
    """Does this word hold downloaded content once the shell has expanded it?"""
    if any(_fetches(inner) for inner in word.subs + word.procs):
        return True
    return any(re.search(r"\$\{?" + re.escape(name) + r"\b", word.text) for name in finding.tainted)


_VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")


def _expand(simple: Simple, finding: Finding) -> None:
    """Put literal values in place of variables that were assigned earlier on this command line.

    ``F=curl; $F ... | sh`` runs curl. Only unquoted words are touched, and only variables whose value was
    written out on the same line; everything else stays as it is, unexpanded.
    """
    if not finding.plain:
        return
    words: list[Word] = []
    for word in simple.words:
        if word.quoted or "$" not in word.text:
            words.append(word)
            continue
        text = _VARIABLE.sub(lambda m: finding.plain.get(m.group(1), m.group(0)), word.text)
        if text == word.text:
            words.append(word)
            continue
        pieces = text.split()
        if not pieces:
            continue
        words.append(Word(text=pieces[0], subs=word.subs, procs=word.procs))
        words += [Word(text=piece) for piece in pieces[1:]]
    simple.words = words


def _script(script: Script, finding: Finding, ps: bool, depth: int) -> None:
    if depth > MAX_DEPTH:
        return
    for pipeline in script:
        fetched = False                  # an earlier stage of this pipeline produces downloaded content
        literal: str | None = None       # text an earlier echo or printf writes
        decoded = False
        read: list[str] = []             # files an earlier stage reads out
        for index, simple in enumerate(pipeline):
            _expand(simple, finding)
            info = inspect(simple)
            _simple(simple, info, finding, ps, depth)
            if info.kind == "stdin" and not info.xargs:
                if fetched:
                    finding.flag("downloaded content is piped into an interpreter")
                elif literal is not None:
                    code = _decode(literal.strip()) if decoded else literal
                    if code:
                        inner_ps = info.family in ("ps", "cmd", "iex")
                        if info.family in _EVAL:
                            _code(code, info.family, finding, depth + 1)
                        else:
                            _script(parse(code, inner_ps, depth + 1), finding, inner_ps, depth + 1)
                for path in read:
                    finding.ran(path)
            if index == 0 and info.program in ("echo", "printf", "write-output", "write-host"):
                plain = [a for a in info.args if not a.text.startswith("-") or a.quoted]
                if any(_carries(a, finding) for a in plain):
                    fetched = True
                elif plain:
                    literal = plain[-1].text if info.program == "printf" else _joined(plain)
            if info.program == "base64" and any(a.text in ("-d", "--decode", "-D") for a in info.args):
                decoded = True
            if info.fetches:
                fetched = True
            if info.program in READERS:
                names = [a.text for a in info.args if not a.text.startswith("-")]
                read += names
                if any(same_file(norm_path(name), known) for name in names for known in finding.downloads):
                    fetched = True
            if fetched:
                if info.program == "tee":
                    for arg in info.args:
                        if not arg.text.startswith("-"):
                            finding.downloaded(arg.text)
                for op, target in simple.redirects:
                    if op in (">", ">>"):
                        finding.downloaded(target.text)


def _simple(simple: Simple, info: Info, finding: Finding, ps: bool, depth: int) -> None:  # noqa: C901
    if info.program:
        finding.commands.append((info.program, [w.text for w in info.args]))
    finding.writes.extend(target.text for op, target in simple.redirects if ">" in op)
    program = info.program
    if program in {"cp", "copy", "copy-item", "install", "mv", "move", "move-item", "tee", "sed",
                   "rm", "del", "remove-item", "set-content", "add-content", "out-file", "touch"}:
        args = [w.text for w in info.args]
        paths = [arg for arg in args if not arg.startswith("-")]
        if program in {"cp", "copy", "copy-item", "install"}:
            finding.writes.extend(paths[-1:])
            finding.writes.extend(args[i + 1] for i, arg in enumerate(args[:-1])
                                  if arg.lower() in ("-destination", "-t", "--target-directory"))
        elif program != "sed" or any(arg.startswith(("-i", "--in-place")) for arg in args):
            finding.writes.extend(paths)
    # Everything substituted into the command line runs before the command does.
    for word in simple.words + [target for _, target in simple.redirects]:
        for inner in word.subs + word.procs:
            _script(inner, finding, ps, depth + 1)
    # A here-document without a quoted delimiter expands $(...) as well.
    for is_literal, body in simple.heredocs:
        if not is_literal:
            probe = _Parser(body + '"', ps, depth + 1)
            holder = Word()
            probe._double_quoted(holder)
            for inner in holder.subs:
                _script(inner, finding, ps, depth + 1)

    if info.assigns:
        if info.head is None:
            for word in simple.words:            # NAME=literal, to be read back by a later command
                match = _ASSIGN.match(word.text)
                if match and not word.subs and not word.procs and len(finding.plain) < 32:
                    finding.plain[match.group(0).rstrip("+=")] = word.text[match.end():]
        value = simple.words[-1] if not info.args else None
        words = info.args or ([value] if value is not None else [])
        text = " ".join(w.text for w in words)
        nested = Simple(words=list(info.args), raw=simple.raw) if info.args else None
        if any(_carries(w, finding) for w in words) or (nested is not None and inspect(nested).fetches) or (
                ps and _PS_FETCH.search(text + " " + simple.raw)):
            finding.tainted.add(info.assigns)
        return
    if info.head is None:
        return
    if _carries(info.head, finding) and not info.head.text.strip("()[]{}.:$ "):
        finding.flag("the output of a download is run as a command")
    elif info.head.subs and ps and _carries(info.head, finding):
        finding.flag("downloaded content is turned into a script block and run")

    if info.fetches:
        for target in download_targets(info):
            finding.downloaded(target)

    family = info.family
    if info.kind == "inline":
        text = _joined(info.code)
        if any(_carries(w, finding) for w in info.code):
            finding.flag("downloaded content is handed to an interpreter as its program")
        elif family == "iex" and _PS_FETCH.search(simple.raw):
            finding.flag("downloaded content is handed to an interpreter as its program")
        if family in ("shell", "eval", "su"):
            _script(parse(text, False, depth + 1), finding, False, depth + 1)
        elif family in ("ps", "iex", "cmd"):
            _script(parse(text, True, depth + 1), finding, True, depth + 1)
        else:
            _code(text, family, finding, depth + 1)
    elif info.kind == "stdin":
        for op, target in simple.redirects:
            if op not in ("<", "<<<"):
                continue
            if _carries(target, finding):
                finding.flag("downloaded content is fed to an interpreter")
            elif op == "<":
                finding.ran(target.text)
            elif family in _EVAL:
                _code(target.text, family, finding, depth + 1)
            else:
                _script(parse(target.text, family != "shell", depth + 1), finding, family != "shell", depth + 1)
        for _, body in simple.heredocs:
            if family in _EVAL:
                _code(body, family, finding, depth + 1)
            else:
                _script(parse(body, family != "shell", depth + 1), finding, family != "shell", depth + 1)
    elif info.kind == "file" and info.path is not None:
        if _carries(info.path, finding) or _URL.match(info.path.text):
            finding.flag("downloaded content is run as a script")
        else:
            finding.ran(info.path.text)
    elif not family:
        program, texts = info.program, [a.text for a in info.args]
        if program in ("mshta", "msiexec", "cscript", "wscript", "rundll32") and any(
                _ANY_URL.search(t) or t.lower().startswith(("javascript:", "vbscript:")) for t in texts):
            finding.flag("a system tool is pointed at a script on another host")
        elif program == "regsvr32" and any(re.match(r"(?i)[/-]i:\s*(?:https?|ftp)://", t) for t in texts):
            finding.flag("a system tool is pointed at a script on another host")
        elif program in RUNNERS:
            for j, arg in enumerate(info.args):
                if not arg.quoted and family_of(program_name(arg.text)) in ("shell", "ps", "cmd"):
                    nested = Simple(words=info.args[j:], raw=simple.raw)
                    _simple(nested, inspect(nested), finding, ps, depth + 1)
                    break
        elif program in STARTERS:
            low = [t.lower() for t in texts]
            named = [texts[i + 1] for i, t in enumerate(low) if t.startswith("-filep") and i + 1 < len(texts)]
            plain = [t for t in texts if not t.startswith(("-", "/"))]
            for path in (named or plain)[:1]:
                finding.ran(path)
        elif _path_like(info.head.text) and not info.fetches:
            finding.ran(info.head.text)


def _code(code: str, family: str, finding: Finding, depth: int) -> None:
    """Inline code for a script interpreter: does it evaluate what it fetches, or start a shell that does?"""
    if depth > MAX_DEPTH:
        return
    evaluator = _EVAL.get(family)
    if evaluator is not None and evaluator.search(code) and _NET.search(code):
        finding.flag("code fetched over the network is evaluated")
    if _SPAWN.search(code) or (family in ("perl", "ruby") and "`" in code):
        for match in _LITERAL.finditer(code):
            text = match.group(2)
            if _FETCH_WORD.search(text):
                text = text.replace('\\"', '"').replace("\\'", "'")
                _script(parse(text, False, depth + 1), finding, False, depth + 1)
