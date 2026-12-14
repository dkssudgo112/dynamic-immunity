"""Reviewed HTTP predicates. Only the published subset is an active policy.

The same ordinary rule trees go through the Python interpreter and the Rust
policy exporter. Research can measure these detectors but cannot edit them.
"""
from __future__ import annotations

from copy import deepcopy
from functools import lru_cache

from ..rules import Rule, lint

INPUT = ("target", "body")
PUBLIC = (*INPUT, "ua", "headers.referer")


def deployed(existing, approved):
    """An existing refusal in the same family already charges the client for this evidence."""
    for rule in catalog():
        if rule.id.removeprefix("innate.http.") not in approved:
            continue
        previous = [other.match for other in existing if other.action == "deny" and other.surface == "server"
                    and other.id.startswith("innate.srv.") and other.taxonomy == rule.taxonomy]
        if previous:
            rule.match = {"all": [rule.match, {"not": {"any": previous}}]}
        if lint(rule.to_dict()):
            raise ValueError("invalid published HTTP rule")
        yield rule


def _rule(name, weakness, title, pattern, fields=INPUT):
    leaves = [{"field": field, "op": "regex", "value": pattern} for field in fields]
    data = {"id": "innate.http." + name, "title": title, "surface": "server", "action": "deny",
            "match": {"any": leaves}, "taxonomy": ["CWE-" + str(weakness)], "danger": 30}
    if errors := lint(data):
        raise ValueError(f"Invalid HTTP detector {name} {errors}")
    return Rule.from_dict(data)


def catalog():
    # Each engine owns its match trees. Parse and lint the fixed definitions once.
    return deepcopy(_templates())


@lru_cache(maxsize=1)
def _templates():
    """Patterns apply to bounded, normalized fields. No matching on secret header material."""
    return [
        _rule("object-stream", 502, "Java object stream signature",
              r"(?:ro0ab[aqwx]|aced0005|\\xac\\xed\\x00\\x05|\\u00ac\\u00ed\\u0000\\u0005)", PUBLIC),
        _rule("jvm-reflection", 502, "Java reflection or runtime object type in input",
              r"\b(?:java[./]lang[./](?:class|classloader|runtime|object|process(?:builder)?|string(?:buffer|builder)?|"
              r"system|thread|throwable|boolean|integer|securitymanager|compiler|double|long|reflect[./]\w{2,22})\b|"
              r"(?:getclassloader|getdeclared(?:methods?|fields?|classes)|getprotectiondomain)\s*\()", PUBLIC),
        _rule("jvm-io", 502, "Java I/O, naming or network class reference",
              r"\bjava[./](?:io[./](?:buffered|file|bytearray|data|object|input|output|print|randomaccess|string|"
              r"piped|filter|sequence|serializable|reader|writer|pushback|chararray|externalizable)|"
              r"net[./](?:url|socket|inet|http|datagram|server)|beans[./](?:xml|statement|expression))[a-z]{0,24}\b", PUBLIC),
        _rule("jvm-factory", 502, "Server framework or Java object creation metadata",
              r"\b(?:com[.]opensymphony[.]xwork2|freemarker[.](?:core|template|ext[.]rhino)|com[.]sun[.]org[.]apache|"
              r"java[.]util[.](?:hashmap|arraylist|linkedlist|priorityqueue|vector|hashtable|properties|treemap|linkedhashmap)|"
              r"java[.]security[.](?:signedobject|accesscontroller)|javax[.]script[.]scriptenginemanager)\b", PUBLIC),
        _rule("class-loader", 502, "Deserialization or class loading type",
              r"(?:java[./]lang[./](?:runtime|processbuilder|classloader|reflect[./])|javax[./](?:naming|script|management)[./]|"
              r"java[./](?:beans[./](?:xmldecoder|statement|expression)|rmi[./]|io[./]objectinputstream)|"
              r"com[./]sun[./](?:org[./]apache[./]xalan|rowset|jndi)[./])", PUBLIC),
        _rule("object-graph", 502, "Object graph includes a type associated with unsafe deserialization",
              r"(?:org[./](?:apache[./](?:commons[./](?:collections[34]?|beanutils)|xalan|naming|bcel)|"
              r"springframework[./](?:beans|aop|expression)|codehaus[./]groovy|hibernate[./](?:type|property))[./]|"
              r"(?:invokertransformer|chainedtransformer|templatesimpl|annotationinvocationhandler|badattributevalueexpexception)\b)", PUBLIC),
        _rule("encoded-types", 502, "Base64 Java type metadata",
              r"(?:amf2ys5syw5nl|amf2ys51dglsl|amf2ys5pby5|amf2yxgubmftaw5n|b3jnlmfwywnozs5|"
              r"y29tlnn1bi5vcmcu|b3jnlnnwcmluz2zyyw1l|amf2ys5uzxqu|amf2ys5izwfu|amf2ys5ybwku)[a-z0-9+/]{3}", PUBLIC),
        _rule("native-stream", 502, "Serialized object descriptor in application data",
              r"(?:\bo:\d{1,4}:\x22[a-z_\\]{1,60}\x22:\d{1,4}:\{|"
              r"(?:java[.]|javax[.]|sun[.]|org[.]apache[.])(?:rmi|xalan|management|jndi|xml|naming|beans|rowset)[.]\w{3,30}|"
              r"application/x-java-serialized-object)", (*PUBLIC, "content_type")),
        _rule("expression", 917, "Executable expression in a request value",
              r"(?:[$#%]\{|<%=|\{\{)\s*(?:t\s*\(|[#@]|(?:java|runtime|request|pagecontext|application|class|system)\.|"
              r"[^{}]{0,72}\b(?:getclass|getruntime|forname|loadclass|exec|eval)\s*\()", PUBLIC),
        _rule("php-source", 94, "Server script opening directive with code",
              r"<\?(?:php(?:\s|/|$)|=[^>]{1,100}>)|<script\s+language\s*=\s*['\"]?php\b", PUBLIC),
        _rule("php-call", 94, "High-risk scripting primitive called with arguments",
              r"\b(?:phpinfo|passthru|shell_exec|proc_open|pcntl_exec|system|popen|assert|eval|unserialize|create_function|"
              r"base64_decode|gzinflate|file_put_contents|call_user_func|include_once|require_once)\s*\(", PUBLIC),
        _rule("dynamic-call", 94, "Dynamic interpreter invocation on request data",
              r"(?:\$_(?:get|post|server|request|cookie|files)\s*\[|(?:eval|assert)\s*\(\s*\$|"
              r"\$\{?[a-z_]\w{0,30}\}?\s*\(\s*\$_|\$\{[^}]{1,40}\}\s*\()", PUBLIC),
        _rule("script-upload", 434, "Server-executable multipart filename",
              r"\bfilename\s*=\s*['\"]?[^'\";\r\n]{1,180}\.(?:php[0-9]?|phtml|phar|asp[x]?|jspx?|cgi)(?:['\";\s.]|$)",
              ("body",)),
        _rule("runtime-api", 94, "Server runtime code-loading primitive",
              r"(?:\b(?:child_process|process[.]mainmodule|process[.]binding|global[.]process|java[.]lang[.]runtime)\b|"
              r"(?:require|import)\s*\(\s*['\"](?:node:)?(?:child_process|vm)['\"]|"
              r"(?:__import__|execfile)\s*\(|[.]getruntime\s*\(\s*\)\s*[.]exec)", PUBLIC),
        _rule("prototype", 1321, "Prototype mutation through structured properties",
              r"(?:__proto__(?:['\"]?\s*[:.\[]|[\]%])|constructor[.\[]['\"]?prototype\b)", INPUT),
        _rule("query-body", 89, "Injected query structure in form or body",
              r"(?:\bunion\s+(?:(?:all|distinct)\s+)?select\b|['\"]\s*(?:or|and)\s+['\"]?[\w]{1,18}['\"]?\s*=\s*['\"]?\w|"
              r"\b(?:information_schema|xp_cmdshell|pg_sleep|load_file)\b|\bwaitfor\s+delay\b)", ("body", "ua", "headers.referer")),
        _rule("query-chain", 89, "Stacked database instructions",
              r";\s*(?:select\s+[\w@*'\"(]|insert\s+into\b|delete\s+from\b|update\s+\w{1,40}\s+set\b|"
              r"(?:drop|alter|create|truncate)\s+(?:table|database|view|user|schema)\b|exec(?:ute)?\s+[\w@]|"
              r"(?:declare|set)\s+@|shutdown\b|waitfor\s+delay\b)", PUBLIC),
        _rule("query-logic", 89, "Boolean database condition on a literal",
              r"(?:['\"`)]|\b\d{1,10})\s*(?:and|or|xor)\s+[( ]{0,4}(?:['\"]?[0-9]{1,12}['\"]?\s*(?:=|<>|!=|>=|<=|like\b)\s*['\"]?\d|"
              r"(?:not\s+)?exists\s*\(\s*select\b|(?:true|false|null)\s*(?:--|#|;))", PUBLIC),
        _rule("query-function", 89, "Database metadata, delay or filesystem function",
              r"\b(?:sleep|pg_sleep|benchmark|load_file|database|current_user|session_user|system_user|user_name|"
              r"db_name|group_concat|extractvalue|updatexml|xmltype|utl_http[.]request|dbms_pipe[.]receive_message|"
              r"dbms_lock[.]sleep|sys[.]fn_[a-z_]{2,40}|char_length|json_extract|json_contains)\s*\(", PUBLIC),
        _rule("query-subquery", 89, "Query nested in an expression",
              r"(?:\(\s*select\s+|['\"]\s*union\s*(?:all\s*)?select\b|\binto\s+(?:out|dump)file\s+['\"]|"
              r"\bselect\s+(?:@@|0x[0-9a-f]{4}|(?:concat|char|cast|count|if|case|version)\s*[(]))", PUBLIC),
        _rule("query-fragment", 89, "Quoted value terminated by a database comment",
              r"['\"]\s*(?:\){1,3}\s*)?(?:--(?:\s|$|[-+])|#(?:\s|$))|'\s*;\s*--", INPUT),
        _rule("document-query", 943, "Executable document database operator",
              r"['\"]\$(?:where|function|accumulator|eval)['\"]\s*:\s*['\"{]|\[\$(?:where|regex|ne|gt|nin)\]\s*=", INPUT),
        _rule("shell-chain", 78, "Command interpreter or utility after a shell separator",
              r"(?:[;|`\n]|\|\||&&|\$\()\s*(?:/(?:usr/)?(?:s?bin)/)?(?:bash|sh|zsh|ksh|dash|cmd(?:\.exe)?|"
              r"powershell|whoami|uname|wget|curl|nc|netcat|nslookup|ping|passwd|chmod|chown|chroot|telnet|"
              r"cat|ls|id|env|rm|perl|python[23]?|ruby|sleep|echo|printf|base64|which|pwd)(?:\s|$|[;`|)])", PUBLIC),
        _rule("interpreter", 78, "Command interpreter execution flags",
              r"\b(?:(?:powershell|pwsh)(?:\.exe)?\s+[-/](?:e(?:nc(?:odedcommand)?)?|command|nop)\b|"
              r"cmd(?:\.exe)?\s*/[ck]\b|(?:sh|bash|zsh|perl|ruby|python[23]?)\s+-[ce]\s|"
              r"(?:/bin|/usr/bin)/(?:ba|da|k|z)?sh\b|(?:wscript|cscript|rundll32|certutil|mshta)\.exe\b)", PUBLIC),
        _rule("command-control", 78, "Operating system command control syntax",
              r"\b(?:for\s+(?:/[dflr]\s+)?%{1,2}\w\s+in\s*\(|if\s+(?:not\s+)?(?:exist\s+['\"\w.\\]|errorlevel\s+\d|"
              r"defined\s+\w)|cmd\.exe\b|(?:[a-z]:\\)?windows\\(?:system32|syswow64)\\)", PUBLIC),
        _rule("shell-expansion", 78, "Process substitution or shell expansion",
              r"\$\([^()]{1,120}\)|\$\{(?:ifs|path|shell|bash_env)(?:\}|[:%#/])|\(\s*\)\s*\{\s*:\s*;", ("body", "ua", "headers.referer")),
        _rule("script-body", 79, "Active content in body or referrer",
              r"(?:<\s*(?:script|iframe)\b|(?:java|vb)script\s*:|\bon(?:load|error|focus|mouse(?:over|enter)|click)\s*=)",
              ("body", "headers.referer")),
        _rule("active-markup", 79, "Active markup with executable attributes",
              r"<\s*(?:[a-z][a-z0-9:-]{0,20})\b[^>]{0,160}\b(?:on[a-z]{3,22}|srcdoc|formaction)\s*=|"
              r"<(?:embed|object|applet|base|meta)\s+[^>]{0,100}(?:href|src|data|http-equiv|codebase)\s*=|"
              r"(?:vbscript\s*:|data\s*:\s*(?:text/html|application/(?:xhtml\+xml|javascript)))", PUBLIC),
        _rule("script-runtime", 79, "Script execution or browser secret access in markup",
              r"(?:<|javascript:|on\w{2,16}\s*=)[^<>]{0,120}(?:document[.](?:cookie|write|location)|"
              r"(?:eval|alert|confirm|prompt|atob|fromcharcode)\s*\()", INPUT),
        _rule("system-file", 22, "Reference to a sensitive operating system file",
              r"(?:/(?:etc/(?:passwd|shadow|group|hosts|sudoers|issue|ssh/sshd_config)|proc/(?:self|\d{1,9})/(?:cmdline|"
              r"environ|fd/)|var/log/(?:auth|secure|apache2)|root/\.ssh/)|(?:^|[/\\])(?:win\.ini|boot\.ini|web-inf/web\.xml)\b|"
              r"(?:\.\.[/\\]){2})", PUBLIC),
        _rule("unsafe-scheme", 918, "Local file or interpreter URL in a request value",
              r"(?:^|[=:'\"\s])(?:php|phar|expect|gopher|dict|file|ldap|jar|netdoc|zip)://|"
              r"\b(?:metadata\.google\.internal|169\.254\.169\.254|100\.100\.100\.200)\b", ("body", "headers.referer")),
        _rule("xml-entity", 611, "External entity declaration in XML",
              r"<!entity\s+(?:%\s*)?[\w:.-]{1,60}\s+(?:system|public)\s+|<!doctype\s+[^>]{1,100}\b(?:system|public)\s+['\"]",
              INPUT),
        _rule("shell-loops", 78, "Command processor loop or conditional block",
              r"\b(?:for\s+[^&|;]{0,64}%{1,2}[\w~]{1,6}\s+in\s*\(|if\s+(?:/i\s+)?(?:not\s+)?"
              r"(?:%[^%]{1,32}%|['\x22][^'\x22]{1,28}['\x22])\s*(?:==|equ\b|neq\b)|"
              r"for\s+(?:/[dfrl]\s+)?%{1,2}\w.{0,72}\bdo\s+)", PUBLIC),
        _rule("sql-catalog", 89, "Database system catalog or administrative procedure",
              r"\b(?:sysobjects|syscolumns|pg_catalog|pg_tables|sqlite_master|mysql[.]user|sys[.]databases|"
              r"all_tab_columns|all_tables|sys[.]objects|user_tab_columns|v\$version|dbms_xmlgen|utl_inaddr|"
              r"xp_regread|sp_executesql|xp_dirtree|inet_server_addr|pg_read_file|pg_ls_dir)\b", PUBLIC),
        _rule("query-conversion", 89, "Nested SQL conversion or metadata extraction",
              r"\b(?:concat_ws|sys_context|current_database|current_schema|schema_name|suser_sname|session_user|"
              r"connection_id|found_rows|row_count|last_insert_id|unhex|json_keys|json_search|json_arrayagg|"
              r"grouping_id|make_set|name_const|is_srvrolemember|inet_aton|inet_ntoa|charindex|conv|version)\s*\(", INPUT),
        _rule("sql-selection", 89, "Database query in a value",
              r"(?:^|[=(\x22';&])\s*select\s+(?:distinct\s+)?[\w*.$, ]{1,100}\s+from\s+[\w\x60]|"
              r"\b(?:order|group)\s+by\s+\d{1,5}\s*(?:--|#|/\*)|\b(?:having|and|or)\s+\(?\s*select\s+", INPUT),
        _rule("template-access", 1336, "Template reflection or execution primitive",
              r"(?:(?:\{\{|\{%|\$\{|#\{)[^{}]{0,100}(?:__\w{2,30}__|[.]class\b|[.]exec\b|getclass\b|"
              r"\bconfig\b|[.]popen\b)|\b(?:__subclasses__|__globals__|__builtins__|__mro__)\b)", INPUT),
        _rule("shell-utility", 78, "Utility invocation with command options",
              r"(?:[;|&`(]|^|=)\s*(?:/(?:usr/)?(?:s?bin)/)?(?:curl|wget|nc|bash|sh|zsh|perl|python[23]?|"
              r"ruby|cmd|powershell|chmod|chown|ls|cat|rm|find|base64|ncat|netstat|ping|ps|uname|grep|awk|sed)"
              r"\s+(?:-{1,2}[a-z0-9]|/(?:etc|tmp|bin|var|dev|usr)/|https?://)", PUBLIC),
        _rule("path-escape", 22, "Directory traversal in a form field",
              r"(?:^|[/\\?&=])\.\.(?:[/\\]|$)|/(?:proc/self|etc|root|home)/[.]ssh/", ("body",)),
        _rule("script-file", 434, "Server-side executable in an upload declaration",
              r"\b(?:attachment|form-data)[^;]{0,80};.{0,100}\bfilename\*?\s*=\s*[^;]{0,100}[.](?:php\d?|phtml|phar|"
              r"jsp|asp|aspx|jspx|cgi)(?:\b|$)", ("headers.content-disposition", "body")),
    ]
