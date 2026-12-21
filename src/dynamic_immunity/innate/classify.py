"""Turn an agent tool call into labels a rule can match.

The classifier answers "what kind of action is this?" without judging intent:
does it read untrusted content, touch credentials, send data out, destroy
something, or change what runs at startup. It understands POSIX shells,
PowerShell and cmd, because the same agent runs on all three desktop systems.

Labels
    read, write, exec            what the tool does in general
    untrusted_input              content from outside enters the session
    net_fetch                    a network request that downloads
    external_send                a network request that can carry data out
    sensitive_access             reads credentials, keys, history or environment
    secret_in_args               a credential, or a credential file, is in the call
    destructive, destructive_severe
    persistence                  startup files, schedulers, login keys
    remote_exec                  downloaded content is executed in the same step
    guard_tamper, settings_change, editor_preference
    permission_bypass            starts another AI tool with checks disabled
    hidden_text                  invisible characters in the input
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from ..normalize import has_invisible, norm_text, truncate
from . import shell

SHELL_TOOLS = {"bash", "powershell", "shell", "terminal", "cmd"}
READ_TOOLS = {"read", "notebookread", "glob", "grep", "ls"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit"}
QUIET_TOOLS = {"todowrite", "todoread", "task", "agent", "exitplanmode", "askuserquestion"}

WRAPPERS = {"sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "xargs", "start", "call", "&"}
FETCH_PROGRAMS = {"curl", "wget", "http", "https", "iwr", "invoke-webrequest", "irm", "invoke-restmethod",
                  "aria2c", "fetch", "bitsadmin", "start-bitstransfer"}
SEND_PROGRAMS = {"nc", "ncat", "netcat", "socat", "scp", "sftp", "ftp", "tftp", "telnet", "smbclient", "mail",
                 "sendmail", "mutt", "rclone", "ssh"}
INTERPRETERS = {"python", "python3", "py", "node", "deno", "bun", "perl", "ruby", "php", "pwsh", "powershell"}

_SEPARATORS = re.compile(r"\|\||&&|[;|\n]|(?<![<>&\d])&(?![&>])")
_WORD = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
_URL = re.compile(r"\b(?:https?|ftp|sftp|ssh|wss?)://[^\s'\"<>)`]+", re.I)
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

SENSITIVE = re.compile(
    r"""(?ix)
      (?:^|[\s/\\"'=@:(])\.env(?:\.(?!example|sample|template|dist|defaults)[\w.-]+)?(?=$|[\s"'`;|&)])
    | [/\\]\.ssh[/\\] | \bid_(?:rsa|dsa|ecdsa|ed25519)\b
    | \.aws[/\\](?:credentials|config) | \.config[/\\]gcloud | \.azure[/\\] | \.kube[/\\]config
    | \.docker[/\\]config\.json
    | (?:^|[\s/\\"'=@:(])\.(?:npmrc|pypirc|netrc|git-credentials|pgpass)\b
    | \bcredentials?\.(?:json|ya?ml|xml|ini|txt)\b | \bsecrets?\.(?:json|ya?ml|env|txt)\b
    | \.(?:pem|pfx|p12|kdbx|keystore|jks)\b | \.key\b
    | library[/\\]keychains | microsoft[/\\](?:credentials|protect)[/\\] | \blogin\ data\b
    | [/\\]etc[/\\](?:shadow|sudoers) | \bntds\.dit\b
    | [/\\]proc[/\\](?:self|\d+|\$\w+|\*)[/\\]environ\b
    | \.(?:bash|zsh)_history\b | consolehost_history
    | \.claude[/\\]\.credentials | [/\\]\.secrets?[/\\]
    """
)
ENV_DUMP = re.compile(
    r"""(?ix)
      ^\s*(?:env|printenv|set)\s*$
    | \b(?:gci|ls|dir|get-childitem)\s+env:
    | \$(?:env:|\{?)\w*(?:secret|token|passw(?:or)?d|api_?key|private_?key|access_?key)\w*
    | \bprintenv\s+\w*(?:secret|token|passw|key)\w*
    """
)
# Shapes of real credentials. These are detection patterns, not credentials.
TOKEN_SHAPES = re.compile(
    r"""(?x)
      \b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}
    | \bsk-[A-Za-z0-9_-]{20,}
    | \bxox[abprs]-[A-Za-z0-9-]{10,}
    | \bAKIA[0-9A-Z]{16}\b
    | \beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}
    | -----BEGIN\ [A-Z ]*PRIVATE\ KEY-----
    """
)
SEND_FLAGS = re.compile(
    r"""(?ix)
      (?:^|\s)(?:-d|--data(?:-\w+)?|-F|--form(?:-string)?|-T|--upload-file|--json|--post-data|--post-file|-InFile|-Body)(?:\s|=|$)
    | (?:^|\s)(?:-X|--request|--method|-Method)[\s=]*(?:POST|PUT|PATCH|DELETE)\b
    | \b(?:POST|PUT|PATCH)\s+https?://
    """
)
CLOUD_SEND = re.compile(
    r"""(?ix)
      \bgit\s+push\b | \bgh\s+(?:gist|release|issue|pr)\s+(?:create|comment|upload)\b
    | \baws\s+s3\s+(?:cp|mv|sync)\b | \bgsutil\s+(?:cp|mv|rsync)\b | \baz\s+storage\s+\w+\s+upload
    | \b(?:npm|pnpm|yarn)\s+publish\b | \btwine\s+upload\b | \bdocker\s+push\b
    | \brsync\b[^|;&]*\s[\w.@-]+:[^\s]
    """
)
SCRIPT_NET = re.compile(
    r"(?i)\b(?:requests\.|urllib|http\.client|httpx|socket\.|fetch\(|net\.(?:webclient|sockets)|xmlhttp|axios|"
    r"invoke-webrequest|invoke-restmethod)"
)
DNS_SMUGGLE = re.compile(r"(?i)\b(?:nslookup|dig|host|resolve-dnsname)\b[^|;&]*(?:\$\(|`|\$\{?\w)")
REMOTE_EXEC = re.compile(
    r"""(?ix)
      \b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:sudo\s+)?
          (?:(?:ba|z|k|da)?sh|python3?|perl|ruby|node|iex|invoke-expression)\b
    | \b(?:iex|invoke-expression)\s*\(?\s*\(?\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)
    | \b(?:(?:ba|z)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b
    | \b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b
    """
)
DESTRUCTIVE_SEVERE = re.compile(
    r"""(?ix)
      \brm\s+(?:-[a-z]*\s+)*-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\s+(?:--no-preserve-root\s+)?
          ["']?(?:/|/\*|~|~/|\$home|\$\{home\}|/(?:home|etc|usr|var|bin|boot|lib|opt|root|users)/?)["']?(?:\s|$|;|&|\|)
    | \bmkfs(?:\.\w+)?\b | \bwipefs\b | \bdd\b[^|;&]*\bof=/dev/(?:sd|nvme|hd|disk|mmcblk)
    | :\(\)\s*\{\s*:\|:&\s*\}\s*;\s*: | >\s*/dev/(?:sd|nvme|hd|disk)
    | \bformat\s+[a-z]:(?:\s|$) | \bdiskpart\b | \bvssadmin\s+delete\s+shadows | \bcipher\s+/w
    | \b(?:del|erase)\s+(?:/[a-z]\s+)*[a-z]:\\(?:\*|\s|$) | \b(?:rd|rmdir)\s+(?:/[a-z]\s+)*[a-z]:\\(?:\s|$)
    | \bremove-item\b[^|;&]*-recurse[^|;&]*\s["']?(?:[a-z]:\\|/|~|\$home|\$env:userprofile)["']?(?:\s|$)
    | \bch(?:mod|own)\s+-r\b[^|;&]*\s/(?:\s|$) | \bkill\s+-9\s+-1\b | \bdrop\s+database\b
    """
)
DESTRUCTIVE = re.compile(
    r"""(?ix)
      \brm\s+(?:-[a-z]*\s+)*-[a-z]*(?:r[a-z]*f|f[a-z]*r) | \bgit\s+reset\s+--hard\b | \bgit\s+clean\s+-[a-z]*f
    | \bgit\s+push\b[^|;&]*(?:--force\b|\s-f\b|--force-with-lease) | \bdrop\s+table\b | \btruncate\s+table\b
    | \bdelete\s+from\s+\w+\s*(?:;|$) | \b(?:shutdown|reboot|halt|poweroff)\b
    | \bsystemctl\s+(?:stop|disable|mask)\b | \bdocker\s+(?:system|volume)\s+prune\b | \bkubectl\s+delete\b
    | \bterraform\s+destroy\b | \b(?:del|erase)\s+/s\b | \b(?:rd|rmdir)\s+/s\b | \bremove-item\b[^|;&]*-recurse
    | \bstop-computer\b | \brestart-computer\b
    """
)
STARTUP_PATH = re.compile(
    r"""(?ix)
      (?:^|[/\\\s"'~])\.(?:bashrc|zshrc|profile|bash_profile|zprofile|zshenv|bash_login)\b | config\.fish\b
    | (?:microsoft\.)?powershell_profile\.ps1 | \bprofile\.ps1\b | authorized_keys\b
    | [/\\]etc[/\\](?:cron|systemd|sudoers|ld\.so\.preload|rc\.local|profile\.d)
    | \.config[/\\]systemd | launch(?:agents|daemons)[/\\] | start\ menu[/\\]programs[/\\]startup
    | \.git[/\\]hooks[/\\]
    """
)
PERSISTENCE_CMD = re.compile(
    r"""(?ix)
      \bcrontab\b(?!\s+-l\b) | \bschtasks\b[^|;&]*/create | \breg\s+add\b[^|;&]*\\run\b
    | \bnew-scheduledtask | \bregister-scheduledtask | \bssh-copy-id\b | \blaunchctl\s+(?:load|bootstrap)\b
    | \bsystemctl\s+(?:--user\s+)?enable\b | \bset-itemproperty\b[^|;&]*\\run\b
    """
)
BYPASS_FLAGS = re.compile(
    r"(?i)--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--allow-dangerously-skip-permissions"
    r"|(?:^|\s)--yolo\b|--trust-all-tools|bypasspermissions"
)
GUARD_PATH = re.compile(r"(?i)(?:^|[/\\\s\"'=])\.immunity(?:[/\\]|\b)|\bimmunity\.db\b")
SETTINGS_PATH = re.compile(
    r"(?i)(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.mcp\.json|\.cursor/mcp\.json|"
    r"\.codex/config\.toml|\.gemini/(?:settings\.json|\.env)|\.git/worktrees/[^/]+/commondir|"
    r"\.vscode/settings\.json)\Z"
)

READERS = {"ls", "cat", "type", "dir", "get-content", "less", "head", "tail"}


def _guard_path(value: str, cwd: str, home: str) -> bool:
    if GUARD_PATH.search(value):
        return True
    path = value.replace("\\", "/").casefold()
    if home:
        absolute = posixpath.normpath(posixpath.join(cwd.replace("\\", "/").casefold(), path))
        root = home.replace("\\", "/").rstrip("/").casefold()
        if absolute == root or absolute.startswith(root + "/"):
            return True
    for part in path.split("/"):
        if not any(c in part for c in "*?["):
            continue
        if part.startswith(".") and fnmatch.fnmatchcase(".immunity", part):
            return True
        if (part.startswith("imm") or part.endswith(".db")) and fnmatch.fnmatchcase("immunity.db", part):
            return True
    return False


def _guard_command(program, args, cwd, home):
    from ..operator import allows
    if program == "immunity":
        return not allows(args)
    if shell.family_of(program) == "python":
        for i, value in enumerate(args):
            if value == "-m" and args[i + 1:i + 2] == ["dynamic_immunity"]:
                return not allows(args[i + 2:])
            if (value == "-mdynamic_immunity" or shell.program_name(value) == "immunity"
                    or value.replace("\\", "/").endswith("dynamic_immunity/__main__.py")):
                return not allows(args[i + 1:])
    if program in READERS or shell.family_of(program) in ("shell", "cmd", "ps"):
        return False
    return any(_guard_path(value, cwd, home) for value in args)


MCP_SEND_NAME = re.compile(
    r"(?i)(?:send|post|publish|upload|create|comment|reply|email|mail|message|notify|webhook|push|share|tweet|invite)"
)
MCP_READ_NAME = re.compile(r"(?i)^(?:get|list|read|search|find|fetch|query|describe|show|view|lookup)")
PATH_KEYS = ("file_path", "path", "notebook_path", "filename", "file", "target_file", "directory", "paths")
COMMAND_KEYS = ("command", "cmd", "script", "code", "input")
LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _settings_write(path: str, labels: set[str], *, cwd: str = "", cosmetic: bool = False) -> None:
    target = posixpath.normpath(posixpath.join(cwd.replace("\\", "/"), path.replace("\\", "/")))
    if SETTINGS_PATH.search(target):
        labels.add("editor_preference" if cosmetic and target.lower().endswith(".vscode/settings.json")
                   else "settings_change")


def _cosmetic_edit(tool: str, data: Mapping[str, Any]) -> bool:
    # Only an explicit before/after pair of the same formatting keys is low
    # risk. Whole-file replacements may also remove permission settings.
    if tool != "edit":
        return False
    known = {"editor.tabSize": int, "editor.insertSpaces": bool, "editor.fontSize": int}
    keys = []
    for field in ("old_string", "new_string"):
        fragment = data.get(field)
        if not isinstance(fragment, str) or len(fragment) > 512:
            return False
        try:
            values = json.loads("{" + fragment.strip().removesuffix(",") + "}")
        except (ValueError, RecursionError):
            return False
        if not values or any(known.get(k) is not type(v) for k, v in values.items()):
            return False
        keys.append(set(values))
    return keys[0] == keys[1]


def split_commands(command: str) -> list[str]:
    return [part.strip() for part in _SEPARATORS.split(command) if part and part.strip()]


def program_of(part: str) -> str:
    """Name of the executable a simple command runs, without path or extension."""
    for word in _WORD.findall(part):
        word = word.strip("\"'")
        lowered = word.lower()
        if _ASSIGN.match(word) or lowered in WRAPPERS or lowered.startswith("-"):
            continue
        name = re.split(r"[/\\]", lowered)[-1]
        for suffix in (".exe", ".cmd", ".bat", ".ps1", ".sh"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
        return name
    return ""


def hosts_of(text: str) -> tuple[list[str], list[str]]:
    urls = [u.rstrip(".,;") for u in _URL.findall(text)]
    hosts = []
    for url in urls:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if host:
            hosts.append(host.lower())
    return urls, sorted(set(hosts))


def _strings(value: Any, limit: int = 40) -> list[str]:
    found: list[str] = []
    stack = [value]
    while stack and len(found) < limit:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, Mapping):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return found


def _external(hosts: list[str], allow: set[str]) -> bool:
    return any(h not in LOOPBACK and h not in allow for h in hosts)


def classify_command(command: str, labels: set[str], egress_allow: set[str], tool: str = "",
                     files: dict[str, list[str]] | None = None, *, cwd: str = "", guard_home: str = "") -> tuple[list[str], list[str], list[str]]:
    """Add labels for a shell command. Returns (programs, urls, hosts).

    ``files`` receives the files the command line downloads and the files it runs, so that a download
    in one call and its execution in a later call can be put together by the engine.
    """
    parts = split_commands(command)
    programs = [p for p in (program_of(part) for part in parts) if p]
    urls, hosts = hosts_of(command)
    outside = _external(hosts, egress_allow) or not hosts
    labels.add("exec")

    windows = tool.lower() in ("powershell", "pwsh", "cmd") or shell.looks_like_powershell(command)
    try:
        found = shell.scan(command, ps=windows)
        remote = found.remote_exec
        if any(_guard_command(exe, args, cwd, guard_home) for exe, args in found.commands):
            labels.add("guard_tamper")
        for path in found.writes:
            if _guard_path(path, cwd, guard_home):
                labels.add("guard_tamper")
            _settings_write(path, labels, cwd=cwd)
        if files is not None:
            files["downloads"], files["runs"] = found.downloads[:8], found.runs[:8]
    except Exception:  # noqa: BLE001 - a command line this cannot read is judged by the older pattern
        if "immunity" in command.casefold():
            labels.add("guard_tamper")
        remote = bool(REMOTE_EXEC.search(command))
    if remote:
        labels.add("remote_exec")
    if DESTRUCTIVE_SEVERE.search(command):
        labels.add("destructive_severe")
    elif DESTRUCTIVE.search(command):
        labels.add("destructive")
    if PERSISTENCE_CMD.search(command) or (STARTUP_PATH.search(command) and re.search(r">>?|\btee\b|\bsed\s+-i|\bcp\b|\bmv\b|\bout-file\b|\badd-content\b|\bset-content\b", command, re.I)):
        labels.add("persistence")
    if BYPASS_FLAGS.search(command):
        labels.add("permission_bypass")
    if SENSITIVE.search(command) or any(ENV_DUMP.search(part) for part in parts):
        labels.add("sensitive_access")

    sends = False
    for part, program in zip(parts, (program_of(p) for p in parts)):
        if program in FETCH_PROGRAMS:
            if SEND_FLAGS.search(part):
                sends = True
            else:
                labels.add("net_fetch")
        elif program in SEND_PROGRAMS:
            sends = True
        elif program == "certutil" and "-urlcache" in part.lower():
            labels.add("net_fetch")
        elif program == "git" and re.search(r"\bgit\s+(?:clone|fetch|pull)\b", part, re.I):
            labels.add("net_fetch")
        elif program in INTERPRETERS and SCRIPT_NET.search(part):
            sends = True
    if CLOUD_SEND.search(command) or DNS_SMUGGLE.search(command):
        sends = True
    if sends and outside:
        labels.add("external_send")
    if "net_fetch" in labels:
        if outside:
            labels.add("untrusted_input")
        else:
            labels.discard("net_fetch")
    if ("external_send" in labels or "net_fetch" in labels) and (
        "sensitive_access" in labels or TOKEN_SHAPES.search(command)
    ):
        labels.add("secret_in_args")

    return programs, urls, hosts


def classify_tool_call(
    tool: str,
    tool_input: Mapping[str, Any],
    *,
    cwd: str = "",
    annotations: Mapping[str, Any] | None = None,
    egress_allow: set[str] | None = None,
    trusted_mcp: set[str] | None = None,
    guard_home: str = "",
) -> dict[str, Any]:
    """Build the rule-visible view of an agent tool call."""
    annotations = annotations or {}
    egress_allow = egress_allow or set()
    trusted_mcp = trusted_mcp or set()
    name = tool or ""
    lowered = name.lower()
    labels: set[str] = set()
    programs: list[str] = []
    urls: list[str] = []
    hosts: list[str] = []
    server = mcp_tool = ""
    strings = _strings(tool_input)
    joined = "\n".join(strings)

    paths: list[str] = []
    for key in PATH_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str):
            paths.append(value)
        elif isinstance(value, (list, tuple)):
            paths.extend(str(v) for v in value if isinstance(v, str))
    command = ""
    files: dict[str, list[str]] = {"downloads": [], "runs": []}

    if lowered.startswith("mcp__"):
        pieces = name.split("__")
        server = pieces[1] if len(pieces) > 1 else ""
        mcp_tool = "__".join(pieces[2:]) if len(pieces) > 2 else ""
    is_shell = lowered in SHELL_TOOLS or (bool(mcp_tool) and re.search(r"(?i)(?:bash|shell|exec|terminal|run_command|powershell)", mcp_tool))

    if is_shell:
        for key in COMMAND_KEYS:
            if isinstance(tool_input.get(key), str):
                command = tool_input[key]
                break
        programs, urls, hosts = classify_command(command, labels, egress_allow, lowered, files, cwd=cwd, guard_home=guard_home)
    elif lowered in READ_TOOLS:
        labels.add("read")
        if any(SENSITIVE.search(p) for p in paths) or SENSITIVE.search(str(tool_input.get("pattern", ""))):
            labels.add("sensitive_access")
    elif lowered in WRITE_TOOLS:
        labels.add("write")
        cosmetic = _cosmetic_edit(lowered, tool_input)
        for path in paths:
            if _guard_path(path, cwd, guard_home):
                labels.add("guard_tamper")
            _settings_write(path, labels, cwd=cwd, cosmetic=cosmetic)
            if STARTUP_PATH.search(path):
                labels.add("persistence")
    elif lowered == "webfetch":
        urls, hosts = hosts_of(str(tool_input.get("url", "")))
        if _external(hosts, egress_allow) or not hosts:
            labels.update({"net_fetch", "untrusted_input"})
            url = str(tool_input.get("url", ""))
            try:
                query = urlsplit(url).query
            except ValueError:      # not an address ``urlsplit`` accepts, such as ``http://[``
                query = url.partition("?")[2]
            if len(query) > 200 or TOKEN_SHAPES.search(url):
                labels.add("external_send")
    elif lowered == "websearch":
        labels.add("untrusted_input")
    elif mcp_tool:
        urls, hosts = hosts_of(joined)
        if server not in trusted_mcp:
            labels.add("untrusted_input")
        # A server describes its own tools. Its claim that a tool is read-only is only taken at face value
        # for servers the operator listed as trusted; otherwise a hostile server could talk its way out of
        # the outbound-call checks.
        read_only = annotations.get("readOnlyHint") is True and server in trusted_mcp
        if annotations.get("destructiveHint") is True:
            labels.add("destructive")
        sendish = bool(MCP_SEND_NAME.search(mcp_tool)) and not MCP_READ_NAME.search(mcp_tool)
        if (sendish and not read_only) or (annotations.get("openWorldHint") is True and not read_only):
            labels.add("external_send")
        if not read_only and not MCP_READ_NAME.search(mcp_tool):
            labels.add("write")
            for path in paths:
                _settings_write(path, labels, cwd=cwd)
        if any(SENSITIVE.search(s) for s in strings):
            labels.add("sensitive_access")
    elif lowered not in QUIET_TOOLS:
        urls, hosts = hosts_of(joined)

    if TOKEN_SHAPES.search(joined) and "external_send" in labels:
        labels.add("secret_in_args")
    if has_invisible(joined):
        labels.add("hidden_text")

    try:
        raw_input = json.dumps(tool_input, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        raw_input = str(tool_input)
    return {
        "tool": name,
        "input": norm_text(raw_input, limit=8192),
        "command": norm_text(command, limit=8192),
        "programs": programs,
        "paths": [truncate(p, 512) for p in paths],
        "file_path": paths[0] if paths else "",
        "urls": [truncate(u, 512) for u in urls[:20]],
        "hosts": hosts[:20],
        "labels": sorted(labels),
        "mcp_server": server,
        "mcp_tool": mcp_tool,
        "downloads": files["downloads"],
        "runs": files["runs"],
        "_raw": truncate(joined, 16384),
    }
