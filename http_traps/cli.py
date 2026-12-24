"""Scan Python for HTTP client mistakes that hang, lie, or leak.

The nightly sync job did not crash. It just never finished. A
vendor's API server accepted the TCP connection, sent half a
response, and then went quiet -- and ``requests.get(url)`` with
no ``timeout=`` waits forever in exactly that situation, because
requests has no default timeout at all. The process sat there
for three days, holding a lock, looking for all the world like a
job that was still working. Nobody got paged, because nothing
had technically failed.

That is the family this tool hunts. ``verify=False`` turns off
TLS certificate checking, so any machine that can get between
you and the server can read and rewrite the traffic, tokens
included. ``resp.json()`` with no status check parses the error
page of a 500 as if it were data. ``status_code == 200`` rejects
the 201 your POST actually returns. A query string glued
together with ``+`` breaks the first time a search term contains
an ``&``. ``except RequestException: pass`` makes an outage
indistinguishable from an empty result set. And an API key typed
straight into a headers dict is in your git history forever,
however quickly you delete the line.

http-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens on the wire
and what to do instead -- usually ``timeout=(3.05, 27)``, a
``Session`` reused in a loop and closed with ``with``, ``json=``
instead of hand-serialized bodies, ``raise_for_status()`` before
``.json()``, and secrets read from the environment. It never
imports or executes the code it scans, and it only knows what
names and literal shapes tell it: ``requests.get`` and a
variable called ``session`` get HTTP rules, a variable called
``x`` mostly does not. Standard library only, Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Detection is name- and shape-based only:
# the tool has no types and follows no imports into other files,
# so it leans on the names requests/httpx/urllib code uses.
# ------------------------------------------------------------------

VERBS = {"get", "post", "put", "patch", "delete", "head",
         "options", "request"}
SESSION_NAMES = {"session", "sess", "http_session",
                 "httpsession", "s"}
CLIENT_NAMES = {"client", "http_client", "httpx_client",
                "api_client"}
RESPONSE_NAMES = {"resp", "response", "res", "result", "r"}
URL_TOKENS = {"url", "uri", "endpoint", "host", "base",
              "address", "link"}
SECRET_TOKENS = {"secret", "token", "password", "passwd",
                 "credential", "credentials"}
HTTP_EXCEPTIONS = {"RequestException", "HTTPError", "URLError",
                   "Timeout", "ConnectTimeout", "ReadTimeout",
                   "ConnectionError", "HTTPStatusError",
                   "TransportError", "ConnectError",
                   "ReadError", "TooManyRedirects",
                   "ChunkedEncodingError", "SSLError"}
API_KEY_HEADERS = {"x-api-key", "api-key", "apikey",
                   "x-auth-token", "x-access-token",
                   "ocp-apim-subscription-key"}
API_KEY_PARAMS = {"api_key", "apikey", "api-key",
                  "access_token", "auth_token", "token",
                  "key", "secret", "client_secret"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0",
               "[::1]", ""}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache"}

_URL_CRED_RE = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/@\s:]+):([^/@\s]+)@")
_BEARER_RE = re.compile(
    r"^(Bearer|Basic)\s+([A-Za-z0-9._\-+/=]{8,})$")
_PLACEHOLDERS = ("{", "<", "*", "xxx", "your", "example",
                 "changeme", "placeholder", "redacted",
                 "password", "hunter2", "...", "todo")


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    out = []
    for tok in re.split(r"[^A-Za-z]+", parts):
        tok = tok.lower()
        if not tok:
            continue
        if tok.endswith("ies") and len(tok) > 3:
            tok = tok[:-3] + "y"
        elif tok.endswith("s") and len(tok) > 3:
            tok = tok[:-1]
        out.append(tok)
    return out


def _has_token(name, tokens):
    return bool(name) and any(t in tokens for t in _tokens(name))


def _is_placeholder(value):
    low = (value or "").lower()
    return any(p in low for p in _PLACEHOLDERS)


# ------------------------------------------------------------------
# Small AST helpers.
# ------------------------------------------------------------------

def _str_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, str):
        return node.value
    return None


def _call_name(node):
    """'requests.get', 'session.post', 'open', ... or ''."""
    if not isinstance(node, ast.Call):
        return ""
    parts = []
    func = node.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
        return ".".join(reversed(parts))
    return parts[0] if parts else ""


def _short_name(node):
    return _call_name(node).rsplit(".", 1)[-1]


def _expr_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and \
                isinstance(key.value, str):
            return key.value
    return None


def _keyword(node, name):
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _has_star_kwargs(node):
    return any(k.arg is None for k in node.keywords)


def _is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _receiver(node):
    if isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute):
        return node.func.value
    return None


def _host_of(url):
    """Host part of a literal URL, or None if not a plain URL."""
    match = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#\s]+)",
                     url or "")
    if not match:
        return None
    host = match.group(1)
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host.split("]")[0] + "]"
    return host.split(":")[0].lower()


def _is_local_host(host):
    if host is None:
        return True
    host = host.lower()
    return host in LOCAL_HOSTS or host.endswith(".local") or \
        host.endswith(".localhost")


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []  # type: List[Finding]
        self.parents = {}   # type: Dict[int, ast.AST]
        self._seen = set()
        self.loop_depth = 0
        # Import aliases: local name -> dotted original.
        self.module_alias = {}   # type: Dict[str, str]
        self.func_alias = {}     # type: Dict[str, str]
        # Crude whole-file tracking (no scopes, by design).
        self.response_vars = {}  # name -> originating call
        self.session_vars = set()  # type: Set[str]
        self.checked_vars = set()  # type: Set[str]
        self.closed_vars = set()   # type: Set[str]
        self.with_vars = set()     # type: Set[str]
        self.returned_vars = set()  # type: Set[str]
        self.open_vars = {}        # name -> open(...) call
        self.str_vars = {}         # name -> string literal
        self.json_dumps_vars = set()  # type: Set[str]
        self.docstring_ids = set()  # type: Set[int]

    # -- plumbing -------------------------------------------------

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        key = (line, code, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            Finding(self.filename, line, severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            line = exc.lineno or 1
            self.findings.append(Finding(
                self.filename, line, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned -- fix the syntax error and re-run; "
                "a file the tool cannot read is reported, never "
                "silently skipped" % (exc.msg or "syntax error")))
            return self.findings
        except ValueError as exc:
            self.findings.append(Finding(
                self.filename, 1, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned" % exc))
            return self.findings
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
        self._prescan(tree)
        self.visit(tree)
        self.findings.sort(
            key=lambda f: (f.line, SEVERITY_RANK[f.severity],
                           f.code))
        return self.findings

    def _prescan(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or \
                        alias.name.split(".")[0]
                    self.module_alias[local] = alias.name \
                        if alias.asname else local
                    if alias.asname:
                        self.module_alias[alias.asname] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    local = alias.asname or alias.name
                    self.func_alias[local] = \
                        module + "." + alias.name
            elif isinstance(node, (ast.Module, ast.FunctionDef,
                                   ast.AsyncFunctionDef,
                                   ast.ClassDef)):
                if node.body and isinstance(
                        node.body[0], ast.Expr) and isinstance(
                        node.body[0].value, ast.Constant):
                    self.docstring_ids.add(
                        id(node.body[0].value))
        # Second pass: needs the alias maps.
        for node in ast.walk(tree):
            if isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name):
                        self.with_vars.add(item.optional_vars.id)
                        if isinstance(item.context_expr,
                                      ast.Call) and \
                                _short_name(
                                    item.context_expr) == "open":
                            self.open_vars[
                                item.optional_vars.id] = \
                                item.context_expr
            elif isinstance(node, ast.Return):
                if isinstance(node.value, ast.Name):
                    self.returned_vars.add(node.value.id)
            elif isinstance(node, ast.Call):
                short = _short_name(node)
                recv = _receiver(node)
                recv_name = _expr_name(recv) \
                    if recv is not None else None
                if recv_name and short == "close":
                    self.closed_vars.add(recv_name)
                if recv_name and short == "raise_for_status":
                    self.checked_vars.add(recv_name)
            elif isinstance(node, ast.Attribute):
                if node.attr in ("status_code", "ok") and \
                        isinstance(node.value, ast.Name):
                    self.checked_vars.add(node.value.id)
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                self._prescan_assign(node)

    def _prescan_assign(self, node):
        value = node.value
        if value is None:
            return
        targets = node.targets if isinstance(node, ast.Assign) \
            else [node.target]
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            name = target.id
            lit = _str_literal(value)
            if lit is not None:
                self.str_vars[name] = lit
            if not isinstance(value, ast.Call):
                continue
            if self._http_kind(value):
                self.response_vars[name] = value
            if self._is_session_ctor(value):
                self.session_vars.add(name)
            if _short_name(value) == "open":
                self.open_vars[name] = value
            if self._is_json_dumps(value):
                self.json_dumps_vars.add(name)

    # -- call classification ----------------------------------------

    def _resolved(self, node):
        """Dotted name with import aliases resolved, or ''."""
        name = _call_name(node)
        if not name:
            return ""
        head, _, rest = name.partition(".")
        if head in self.module_alias:
            base = self.module_alias[head]
            return base + ("." + rest if rest else "")
        if not rest and head in self.func_alias:
            return self.func_alias[head]
        return name

    def _http_kind(self, node):
        """'requests', 'httpx', 'session', 'urllib' or None."""
        if not isinstance(node, ast.Call):
            return None
        resolved = self._resolved(node)
        short = resolved.rsplit(".", 1)[-1]
        if resolved in ("urllib.request.urlopen",
                        "urllib.request.urlretrieve",
                        "urlopen", "urlretrieve") and \
                ("." in resolved or
                 _call_name(node) in self.func_alias):
            return "urllib"
        if short not in VERBS:
            return None
        head = resolved.split(".")[0]
        if head == "requests" and "." in resolved:
            return "requests"
        if head == "httpx" and "." in resolved:
            return "httpx"
        if resolved.startswith("requests.") or \
                resolved.startswith("httpx."):
            return head
        recv = _receiver(node)
        recv_name = _expr_name(recv) if recv is not None else None
        if recv_name and (recv_name in self.session_vars or
                          recv_name.lower() in SESSION_NAMES or
                          recv_name.lower() in CLIENT_NAMES):
            return "session"
        return None

    def _is_session_ctor(self, node):
        resolved = self._resolved(node)
        return resolved in ("requests.Session", "httpx.Client",
                            "httpx.AsyncClient", "Session",
                            "Client") and (
            "." in resolved or
            _call_name(node) in self.func_alias or
            _call_name(node) in ("Session", "Client"))

    def _is_json_dumps(self, node):
        resolved = self._resolved(node)
        return resolved == "json.dumps" or (
            resolved == "dumps" and
            _call_name(node) in self.func_alias)

    def _url_arg(self, node, kind):
        kw = _keyword(node, "url")
        if kw is not None:
            return kw
        if not node.args:
            return None
        # requests.request(method, url, ...) / session.request
        if _short_name(node) == "request" and \
                len(node.args) >= 2:
            return node.args[1]
        return node.args[0]

    def _url_literal(self, node):
        """Literal URL text of an expression, resolving one
        variable hop, or None."""
        lit = _str_literal(node)
        if lit is not None:
            return lit
        if isinstance(node, ast.Name):
            return self.str_vars.get(node.id)
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            if isinstance(first, ast.Constant) and \
                    isinstance(first.value, str):
                return first.value
        if isinstance(node, ast.BinOp) and \
                isinstance(node.op, ast.Add):
            return _str_literal(node.left)
        return None

    # -- loops / functions (depth tracking) --------------------------

    def visit_For(self, node):
        self._check_retry_loop(node)
        self.loop_depth += 1
        self.generic_visit(node)
        self.loop_depth -= 1

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        self._check_retry_loop(node)
        self.loop_depth += 1
        self.generic_visit(node)
        self.loop_depth -= 1

    def visit_FunctionDef(self, node):
        saved = self.loop_depth
        self.loop_depth = 0
        self.generic_visit(node)
        self.loop_depth = saved

    visit_AsyncFunctionDef = visit_FunctionDef

    # -- calls --------------------------------------------------------

    def visit_Call(self, node):
        kind = self._http_kind(node)
        short = _short_name(node)
        resolved = self._resolved(node)
        recv = _receiver(node)
        recv_name = _expr_name(recv) if recv is not None else None

        if kind:
            self._check_http_call(node, kind)
        if self._is_session_ctor(node):
            self._check_ctor(node, resolved)
        # verify=False / timeout=None on verb-shaped calls whose
        # receiver we could not classify still smell like HTTP.
        if not kind and short in VERBS and recv_name and \
                _has_token(recv_name, {"http", "api", "rest",
                                       "web"}):
            self._check_verify_timeout(node, "session")
        if resolved.endswith("_create_unverified_context") or \
                short == "_create_unverified_context":
            self.add(
                node, "error", "unverified-ssl-context",
                "ssl._create_unverified_context() builds a TLS "
                "context that accepts any certificate from "
                "anyone: a machine in the middle can present a "
                "self-signed cert for your bank's hostname and "
                "the connection succeeds, with your headers and "
                "tokens readable in transit. Use "
                "ssl.create_default_context() and fix the "
                "certificate problem (a CA bundle via cafile=) "
                "instead of switching verification off")
        if short == "disable_warnings":
            self.add(
                node, "warning", "silenced-tls-warning",
                "disable_warnings() silences urllib3's "
                "InsecureRequestWarning -- the one alarm that "
                "fires when a request goes out with "
                "verify=False and any certificate is accepted. "
                "Silencing it does not make the connection "
                "safe, it makes the unsafe connection "
                "invisible to the next person. Fix verification "
                "(or pass a CA bundle) and delete this line")
        if short in ("filterwarnings", "simplefilter"):
            for arg in list(node.args) + \
                    [k.value for k in node.keywords]:
                if "InsecureRequestWarning" in ast.dump(arg):
                    self.add(
                        node, "warning", "silenced-tls-warning",
                        "filtering out InsecureRequestWarning "
                        "hides the alarm that fires when a "
                        "request goes out with verify=False "
                        "and any certificate is accepted -- "
                        "the connection stays interceptable, "
                        "it just stops telling anyone. Fix "
                        "verification (or pass a CA bundle) "
                        "and remove the filter")
                    break
        if short == "json" and recv is not None:
            self._check_json_call(node, recv, recv_name)
        if short in ("iter_content", "iter_lines") and \
                recv is not None:
            self._check_iter_content(node, short, recv,
                                     recv_name)
        if short == "write" and recv is not None and node.args:
            self._check_write(node, recv, recv_name)
        if short in ("write_text", "write_bytes") and node.args:
            self._check_write_bytes_text(node, short)
        if short in ("HTTPBasicAuth", "HTTPDigestAuth") and \
                len(node.args) >= 2:
            password = _str_literal(node.args[1])
            if password and not _is_placeholder(password):
                self.add(
                    node, "error", "hardcoded-basic-auth",
                    "%s() with the password typed into the "
                    "source: it is now in every clone and in "
                    "git history even after you delete the "
                    "line, so treat it as published and rotate "
                    "it. Read credentials from the environment "
                    "or a secrets manager: "
                    "os.environ['API_PASSWORD']" % short)
        self._check_dict_secrets(node)
        self.generic_visit(node)

    def _check_http_call(self, node, kind):
        name = _call_name(node)
        self._check_verify_timeout(node, kind)
        if kind in ("requests", "session", "urllib"):
            timeout = _keyword(node, "timeout")
            positional_timeout = kind == "urllib" and \
                len(node.args) >= 3
            if timeout is None and not positional_timeout and \
                    not _has_star_kwargs(node):
                if kind == "urllib":
                    fix = "urlopen(url, timeout=10)"
                    who = "urllib"
                else:
                    fix = "timeout=(3.05, 27)"
                    who = "requests"
                self.add(
                    node, "warning", "no-timeout",
                    "%s() with no timeout=: %s has no default "
                    "timeout, so if the server accepts the "
                    "connection and then stalls -- half a "
                    "response, a dead load balancer, a hung "
                    "backend -- this call waits forever and the "
                    "job looks alive while doing nothing. Pass "
                    "%s (connect, read) so a stuck peer becomes "
                    "an exception you can log and retry"
                    % (name, who, fix))
        if kind in ("requests", "httpx") and self.loop_depth:
            self.add(
                node, "warning", "requests-in-loop",
                "%s() inside a loop opens a brand-new "
                "connection every iteration: a fresh TCP (and "
                "TLS) handshake per request, no keep-alive, no "
                "shared headers or auth, and a socket churn "
                "that can exhaust ephemeral ports on a long "
                "list. Create one Session (httpx.Client) "
                "outside the loop, reuse it for every item, "
                "and close it with 'with'" % name)
        url_node = self._url_arg(node, kind)
        if url_node is not None:
            self._check_url_expr(url_node, node)
            self._check_query_concat(url_node, node)
        # base_url= on clients is checked in _check_ctor.
        self._check_auth_and_body(node, kind, url_node)

    def _check_ctor(self, node, resolved):
        self._check_verify_timeout(node, "httpx"
                                   if "httpx" in resolved
                                   else "session")
        base = _keyword(node, "base_url")
        if base is not None:
            self._check_url_expr(base, node)
        headers = _keyword(node, "headers")
        if headers is not None:
            self._check_headers_dict(headers, node)

    def _check_verify_timeout(self, node, kind):
        verify = _keyword(node, "verify")
        if verify is not None and _is_false(verify):
            self.add(
                node, "error", "verify-false",
                "verify=False switches off TLS certificate "
                "checking: the connection is still encrypted, "
                "but to whoever answers -- any machine that "
                "can redirect the traffic can present any "
                "certificate, read your Authorization header "
                "and rewrite the response, and nothing will "
                "complain. Leave verification on; for a "
                "private CA pass verify='/path/to/ca-bundle.pem' "
                "instead")
        timeout = _keyword(node, "timeout")
        if timeout is not None and _is_none(timeout):
            if kind == "httpx":
                extra = (" httpx normally defaults to 5 "
                         "seconds; timeout=None explicitly "
                         "removes that safety net.")
            else:
                extra = ""
            self.add(
                node, "error", "timeout-none",
                "timeout=None means wait forever: a server "
                "that accepts the connection and then stalls "
                "hangs this call indefinitely, and the "
                "process looks busy while doing nothing.%s "
                "Pass a real budget such as "
                "timeout=(3.05, 27) -- connect, then read -- "
                "so a stuck peer raises instead" % extra)

    def _check_auth_and_body(self, node, kind, url_node):
        auth = _keyword(node, "auth")
        if auth is not None:
            if isinstance(auth, (ast.Tuple, ast.List)) and \
                    len(auth.elts) >= 2:
                password = _str_literal(auth.elts[1])
                if password and not _is_placeholder(password):
                    self.add(
                        node, "error", "hardcoded-basic-auth",
                        "auth= with the password typed into "
                        "the source: it is now in every clone "
                        "and in git history even after you "
                        "delete the line, so treat it as "
                        "published and rotate it. Read it "
                        "from the environment: auth=(user, "
                        "os.environ['API_PASSWORD'])")
            url = self._url_literal(url_node) \
                if url_node is not None else None
            if url and url.startswith("http://") and \
                    not _is_local_host(_host_of(url)):
                self.add(
                    node, "error", "basic-auth-over-http",
                    "basic auth sent to a plain http:// URL: "
                    "the Authorization header is only "
                    "base64, not encryption, so anyone on "
                    "the network path can read the username "
                    "and password straight off the wire and "
                    "replay them. Use https:// for anything "
                    "carrying credentials")
        headers = _keyword(node, "headers")
        if headers is not None:
            self._check_headers_dict(headers, node)
            url = self._url_literal(url_node) \
                if url_node is not None else None
            if url and url.startswith("http://") and \
                    not _is_local_host(_host_of(url)) and \
                    isinstance(headers, ast.Dict):
                for key, value in zip(headers.keys,
                                      headers.values):
                    k = _str_literal(key) if key else None
                    v = _str_literal(value)
                    if k and k.lower() == "authorization" and \
                            v and v.startswith("Basic "):
                        self.add(
                            node, "error",
                            "basic-auth-over-http",
                            "a Basic Authorization header "
                            "sent to a plain http:// URL: "
                            "base64 is an encoding, not "
                            "encryption, so anyone on the "
                            "network path can decode the "
                            "username and password and replay "
                            "them. Use https:// for anything "
                            "carrying credentials")
        data = _keyword(node, "data")
        if data is not None:
            manual = (isinstance(data, ast.Call) and
                      self._is_json_dumps(data)) or (
                      isinstance(data, ast.Name) and
                      data.id in self.json_dumps_vars)
            if manual:
                self.add(
                    node, "warning", "manual-json-dumps",
                    "data=json.dumps(...) hand-serializes the "
                    "body but does not set Content-Type: "
                    "application/json, so plenty of APIs "
                    "reject it, parse it as form data, or "
                    "store it as an opaque string -- and the "
                    "failure looks like a server bug. Pass "
                    "json=payload instead and let the library "
                    "serialize it and set the header")
        params = _keyword(node, "params")
        if params is not None and isinstance(params, ast.Dict):
            self._check_params_dict(params, node)

    def _check_headers_dict(self, headers, node):
        if not isinstance(headers, ast.Dict):
            return
        for key, value in zip(headers.keys, headers.values):
            k = _str_literal(key) if key is not None else None
            v = _str_literal(value)
            if not k or v is None or _is_placeholder(v):
                continue
            if k.lower() == "authorization" and \
                    _BEARER_RE.match(v):
                self.add(
                    node, "error", "hardcoded-authorization",
                    "a literal Authorization token in the "
                    "source: it is in every clone and in git "
                    "history even after you delete the line, "
                    "so treat it as published and rotate it. "
                    "Build the header from the environment: "
                    "'Bearer ' + os.environ['API_TOKEN']")
            elif k.lower() in API_KEY_HEADERS and len(v) >= 8:
                self.add(
                    node, "error", "hardcoded-api-key",
                    "a literal %s value in the source: API "
                    "keys in code end up in git history, "
                    "build logs and screenshots, and stay "
                    "valid until someone rotates them. Read "
                    "it from the environment: "
                    "os.environ['API_KEY']" % k)

    def _check_params_dict(self, params, node):
        for key, value in zip(params.keys, params.values):
            k = _str_literal(key) if key is not None else None
            v = _str_literal(value)
            if k and k.lower() in API_KEY_PARAMS and v and \
                    len(v) >= 8 and not _is_placeholder(v):
                self.add(
                    node, "error", "hardcoded-api-key",
                    "a literal %s in the query params: it is "
                    "in the source and git history, and query "
                    "strings also land in server and proxy "
                    "logs in plain text. Read the key from "
                    "the environment and prefer an "
                    "Authorization header over a URL "
                    "parameter" % k)

    def _check_dict_secrets(self, node):
        # headers=/params= passed to unclassified calls, and
        # dict(...) construction, still get the header check.
        for kw_name in ("headers",):
            value = _keyword(node, kw_name)
            if value is not None:
                self._check_headers_dict(value, node)

    # -- URLs ---------------------------------------------------------

    def _check_url_expr(self, expr, node):
        url = self._url_literal(expr)
        if not url or not url.startswith("http://"):
            return
        host = _host_of(url)
        if host is None or "{" in host or _is_local_host(host):
            return
        self.add(
            node, "warning", "plain-http-url",
            "plain http:// URL to %s: everything on this "
            "request -- path, query string, headers, body -- "
            "crosses the network readable and rewritable by "
            "anyone on the path, and many APIs now redirect "
            "or refuse http outright. Use https:// (localhost "
            "is fine over http; a real host is not)" % host)

    def _check_query_concat(self, expr, node):
        if isinstance(expr, ast.Name):
            return  # built elsewhere; assignment site is checked
        dumped = ast.dump(expr)
        if "quote" in dumped or "urlencode" in dumped:
            return
        shape = False
        if isinstance(expr, ast.JoinedStr):
            text = "".join(v.value for v in expr.values
                           if isinstance(v, ast.Constant)
                           and isinstance(v.value, str))
            has_value = any(isinstance(v, ast.FormattedValue)
                            for v in expr.values)
            shape = has_value and ("?" in text and "=" in text)
        elif isinstance(expr, ast.BinOp) and \
                isinstance(expr.op, ast.Add):
            literals = [n.value for n in ast.walk(expr)
                        if isinstance(n, ast.Constant)
                        and isinstance(n.value, str)]
            has_var = any(isinstance(n, ast.Name)
                          for n in ast.walk(expr))
            shape = has_var and any(
                ("?" in lit or "&" in lit) and "=" in lit
                for lit in literals)
        if shape:
            self.add(
                node, "warning", "query-string-concat",
                "query string built by string concatenation: "
                "the first value containing '&', '=', '#', a "
                "space or a non-ASCII character silently "
                "splits into extra parameters or truncates "
                "the URL, so the server sees a different "
                "request than you meant. Pass params={...} "
                "and let the library URL-encode, or build "
                "with urllib.parse.urlencode")

    # -- response handling ---------------------------------------------

    def _check_json_call(self, node, recv, recv_name):
        if isinstance(recv, ast.Call) and self._http_kind(recv):
            self.add(
                node, "warning", "json-without-status-check",
                ".json() called straight on the response with "
                "no status check: when the server returns a "
                "500 with an HTML error page this raises a "
                "JSON decode error that hides the real "
                "failure, and when it returns a JSON error "
                "body you parse the error as if it were data. "
                "Keep the response, call raise_for_status() "
                "(or check status_code), then .json()")
        elif recv_name and recv_name in self.response_vars \
                and recv_name not in self.checked_vars:
            self.add(
                node, "warning", "json-without-status-check",
                "%s.json() with no raise_for_status() or "
                "status check on %s anywhere in this file: a "
                "500's HTML error page raises a JSON decode "
                "error that hides the real failure, and a "
                "JSON error body gets parsed as if it were "
                "data. Call %s.raise_for_status() first"
                % (recv_name, recv_name, recv_name))

    def _check_iter_content(self, node, short, recv, recv_name):
        origin = None
        if isinstance(recv, ast.Call) and self._http_kind(recv):
            origin = recv
        elif recv_name and recv_name in self.response_vars:
            origin = self.response_vars[recv_name]
        if origin is not None and \
                not _is_true(_keyword(origin, "stream")):
            self.add(
                node, "warning", "iter-content-no-stream",
                "%s() on a response fetched without "
                "stream=True: the whole body was already "
                "downloaded into memory before this loop "
                "starts, so the chunking saves nothing and a "
                "large file still lands in RAM in one piece. "
                "Pass stream=True on the request so the body "
                "actually arrives chunk by chunk" % short)
        if short == "iter_content":
            chunk = _keyword(node, "chunk_size")
            if chunk is None and node.args:
                chunk = node.args[0]
            tiny = chunk is None or _is_none(chunk) or (
                isinstance(chunk, ast.Constant)
                and chunk.value == 1)
            if tiny:
                self.add(
                    node, "warning", "iter-content-chunk-size",
                    "iter_content() with no chunk_size: "
                    "requests defaults to chunk_size=1, so "
                    "this loop runs once per byte -- a 10 MB "
                    "download becomes ten million iterations "
                    "and crawls. Pass a real size: "
                    "iter_content(chunk_size=8192) (or "
                    "65536 for big files)")

    def _content_attr(self, expr):
        """The .content/.text attribute node inside expr, if it
        is a response body access."""
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Attribute) and \
                    sub.attr in ("content", "text"):
                base = sub.value
                if isinstance(base, ast.Call) and \
                        self._http_kind(base):
                    return sub
                name = _expr_name(base)
                if name and (name in self.response_vars or
                             name.lower() in RESPONSE_NAMES):
                    return sub
        return None

    def _check_write(self, node, recv, recv_name):
        attr = self._content_attr(node.args[0])
        if attr is None:
            return
        open_node = None
        if isinstance(recv, ast.Call) and \
                _short_name(recv) == "open":
            open_node = recv
        elif recv_name and recv_name in self.open_vars:
            open_node = self.open_vars[recv_name]
        mode = None
        if open_node is not None:
            mode = self._open_mode(open_node)
        if mode is not None and mode != "":
            binary = "b" in mode
            if not binary and attr.attr == "content":
                self.add(
                    node, "error", "text-mode-response-write",
                    "writing response.content (bytes) to a "
                    "file opened in text mode %r: write() "
                    "raises TypeError: write() argument must "
                    "be str, not bytes -- usually after the "
                    "download already happened. Open with "
                    "'wb' for .content, or write .text to a "
                    "text file opened with encoding='utf-8'"
                    % mode)
                return
            if binary and attr.attr == "text":
                self.add(
                    node, "error", "text-mode-response-write",
                    "writing response.text (str) to a file "
                    "opened in binary mode %r: write() "
                    "raises TypeError: a bytes-like object "
                    "is required, not 'str'. Write .content "
                    "to the binary file, or open in text "
                    "mode with encoding='utf-8' for .text"
                    % mode)
                return
        if attr.attr == "content":
            self.add(
                node, "warning", "whole-response-content",
                "writing response.content in one piece: the "
                "entire body was downloaded into memory "
                "before this write, so a large file (or an "
                "error page that is not the file you "
                "expected) sits in RAM whole. For downloads "
                "use stream=True with "
                "iter_content(chunk_size=8192) and write "
                "chunk by chunk")

    def _check_write_bytes_text(self, node, short):
        attr = self._content_attr(node.args[0])
        if attr is None:
            return
        if short == "write_text" and attr.attr == "content":
            self.add(
                node, "error", "text-mode-response-write",
                "write_text(response.content): .content is "
                "bytes and write_text takes str, so this "
                "raises TypeError after the download. Use "
                "write_bytes(response.content), or "
                "write_text(response.text, "
                "encoding='utf-8')")
        elif short == "write_bytes" and attr.attr == "text":
            self.add(
                node, "error", "text-mode-response-write",
                "write_bytes(response.text): .text is str "
                "and write_bytes takes bytes, so this "
                "raises TypeError -- and the encoding "
                "requests guessed for .text may not be the "
                "bytes the server sent anyway. Use "
                "write_bytes(response.content)")
        elif short == "write_bytes" and attr.attr == "content":
            self.add(
                node, "warning", "whole-response-content",
                "write_bytes(response.content) downloads "
                "the entire body into memory before "
                "writing: fine for a small payload, an "
                "out-of-memory risk for a real file. For "
                "downloads use stream=True with "
                "iter_content(chunk_size=8192)")

    def _open_mode(self, node):
        mode_node = None
        if len(node.args) >= 2:
            mode_node = node.args[1]
        kw = _keyword(node, "mode")
        if kw is not None:
            mode_node = kw
        if mode_node is None:
            return ""
        return _str_literal(mode_node)

    # -- comparisons ----------------------------------------------------

    def visit_Compare(self, node):
        operands = [node.left] + list(node.comparators)
        for op, left, right in zip(node.ops, operands,
                                   operands[1:]):
            if not isinstance(op, (ast.Eq, ast.NotEq)):
                continue
            for a, b in ((left, right), (right, left)):
                if isinstance(a, ast.Attribute) and \
                        a.attr == "status_code" and \
                        isinstance(b, ast.Constant) and \
                        b.value == 200:
                    self.add(
                        node, "warning", "status-200-only",
                        "status_code compared to exactly 200: "
                        "plenty of successful responses are "
                        "not 200 -- 201 Created from a POST, "
                        "202 Accepted, 204 No Content -- and "
                        "this check treats them all as "
                        "failures (or, with !=, raises on "
                        "success). Use raise_for_status(), "
                        "resp.ok, or 200 <= status_code < 300")
                    break
        self.generic_visit(node)

    def _check_truthiness(self, test):
        target = test
        if isinstance(target, ast.UnaryOp) and \
                isinstance(target.op, ast.Not):
            target = target.operand
        if isinstance(target, ast.Attribute) and \
                target.attr == "status_code":
            self.add(
                target, "warning", "status-code-truthiness",
                "'if resp.status_code:' is true for almost "
                "every response, including 404 and 500 -- a "
                "status code is a non-zero integer, so this "
                "branch runs on errors too and the failure "
                "path is dead code. Check resp.ok, "
                "200 <= resp.status_code < 300, or call "
                "raise_for_status()")

    def visit_If(self, node):
        self._check_truthiness(node.test)
        self.generic_visit(node)

    # -- assignments ------------------------------------------------------

    def visit_Assign(self, node):
        value = node.value
        if isinstance(value, ast.Dict):
            self._check_headers_dict(value, node)
        for target in node.targets:
            self._check_assign_target(node, target, value)
        # url-ish variable built by concatenation / f-string.
        for target in node.targets:
            name = _expr_name(target)
            if name and _has_token(name, URL_TOKENS):
                self._check_url_expr(value, node)
                self._check_query_concat(value, node)
        self.generic_visit(node)

    def _check_assign_target(self, node, target, value):
        lit = _str_literal(value)
        if isinstance(target, ast.Attribute):
            attr = target.attr
            base_name = _expr_name(target.value)
            if attr == "verify" and _is_false(value) and \
                    base_name and (base_name in self.session_vars
                                   or base_name.lower() in
                                   SESSION_NAMES | CLIENT_NAMES):
                self.add(
                    node, "error", "verify-false",
                    "%s.verify = False switches off TLS "
                    "certificate checking for every request "
                    "this session makes from now on -- not "
                    "just one call -- so any machine that can "
                    "redirect the traffic can read headers "
                    "and rewrite responses. Leave "
                    "verification on, or set verify to a CA "
                    "bundle path" % base_name)
            if attr == "check_hostname" and _is_false(value):
                self.add(
                    node, "error", "unverified-ssl-context",
                    "check_hostname = False: the certificate "
                    "may be valid but for a completely "
                    "different host, and the connection "
                    "succeeds anyway -- that is the check "
                    "that stops a valid cert for "
                    "attacker.example being presented for "
                    "your API's hostname. Keep hostname "
                    "checking on and fix the certificate or "
                    "CA bundle instead")
            if attr == "verify_mode" and \
                    "CERT_NONE" in ast.dump(value):
                self.add(
                    node, "error", "unverified-ssl-context",
                    "verify_mode = ssl.CERT_NONE tells the "
                    "TLS stack not to validate the server's "
                    "certificate at all: anyone who can "
                    "redirect the traffic can present any "
                    "certificate and read or rewrite the "
                    "exchange, tokens included. Use "
                    "ssl.CERT_REQUIRED with a proper CA "
                    "bundle (ssl.create_default_context())")
            if attr == "encoding" and isinstance(
                    value, ast.Attribute) and \
                    value.attr == "apparent_encoding":
                self.add(
                    node, "warning", "apparent-encoding",
                    "resp.encoding = resp.apparent_encoding "
                    "guesses the charset by sniffing the "
                    "body with a statistical detector: it is "
                    "slow on large responses, wrong on short "
                    "or ambiguous ones, and quietly overrides "
                    "what the server actually declared. "
                    "Trust the Content-Type charset, decode "
                    ".content yourself with the known "
                    "encoding, or set resp.encoding to the "
                    "encoding the API documents")
            return
        if not isinstance(target, ast.Name):
            return
        name = target.id
        # Hardcoded secret assignments.
        if lit is not None and len(lit) >= 12 and \
                not _is_placeholder(lit):
            tokens = _tokens(name)
            secretish = (
                ("api" in tokens and "key" in tokens) or
                _has_token(name, SECRET_TOKENS) or
                name.isupper() and _has_token(
                    name, {"key", "token", "secret"}))
            bearer = _BEARER_RE.match(lit)
            if bearer:
                self.add(
                    node, "error", "hardcoded-authorization",
                    "a literal %s token assigned in the "
                    "source: it is in every clone and in git "
                    "history even after you delete the line, "
                    "so treat it as published and rotate it. "
                    "Read it from the environment: "
                    "os.environ['API_TOKEN']" % bearer.group(1))
            elif secretish:
                self.add(
                    node, "error", "hardcoded-api-key",
                    "%s assigned a literal secret in the "
                    "source: it is in every clone and in git "
                    "history even after you delete the line, "
                    "so treat it as published and rotate it. "
                    "Read it from the environment: "
                    "os.environ['%s']" % (name, name.upper()))
        # Session / streamed response lifecycle.
        if isinstance(value, ast.Call):
            if self._is_session_ctor(value) and \
                    name not in self.with_vars and \
                    name not in self.closed_vars and \
                    name not in self.returned_vars:
                self.add(
                    node, "warning", "session-not-closed",
                    "%s is created but never closed and not "
                    "used as a context manager in this file: "
                    "its connection pool and sockets linger "
                    "until garbage collection, which in a "
                    "long-running process means leaked "
                    "connections and 'unclosed socket' "
                    "warnings. Use 'with ... as %s:' or call "
                    "%s.close() when done"
                    % (name, name, name))
            if self._http_kind(value) and \
                    _is_true(_keyword(value, "stream")) and \
                    name not in self.with_vars and \
                    name not in self.closed_vars and \
                    name not in self.returned_vars:
                self.add(
                    node, "warning",
                    "streamed-response-not-closed",
                    "%s is fetched with stream=True but "
                    "never closed and not used as a context "
                    "manager: the connection stays checked "
                    "out of the pool until the body is fully "
                    "read, so an early break or an exception "
                    "leaks it and later requests stall "
                    "waiting for a free connection. Use "
                    "'with ... as %s:' or %s.close() in a "
                    "finally block" % (name, name, name))

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._check_assign_target(node, node.target,
                                      node.value)
        self.generic_visit(node)

    # -- string literals anywhere (credentials in URL) -------------------

    def visit_Constant(self, node):
        if isinstance(node.value, str) and \
                id(node) not in self.docstring_ids:
            match = _URL_CRED_RE.match(node.value)
            if match and not _is_placeholder(match.group(2)):
                self.add(
                    node, "error", "credentials-in-url",
                    "credentials embedded in a URL literal "
                    "(scheme://user:password@host): the "
                    "password is in the source and git "
                    "history, and URLs get copied into logs, "
                    "error messages and browser history "
                    "whole. Rotate that password, and pass "
                    "auth= built from environment variables "
                    "instead")
        self.generic_visit(node)

    # -- exception handling ------------------------------------------------

    def _handler_names(self, handler):
        if handler.type is None:
            return None  # bare except
        names = []
        for sub in ast.walk(handler.type):
            if isinstance(sub, ast.Attribute):
                names.append(sub.attr)
            elif isinstance(sub, ast.Name):
                names.append(sub.id)
        return names

    def _try_has_http(self, node):
        return any(isinstance(sub, ast.Call) and
                   self._http_kind(sub)
                   for stmt in node.body
                   for sub in ast.walk(stmt))

    def visit_Try(self, node):
        has_http = self._try_has_http(node)
        caught = []
        for handler in node.handlers:
            names = self._handler_names(handler)
            if names:
                caught.extend(names)
            body = handler.body
            swallows = len(body) == 1 and (
                isinstance(body[0], ast.Pass) or
                (isinstance(body[0], ast.Expr) and
                 isinstance(body[0].value, ast.Constant)
                 and body[0].value.value is Ellipsis))
            if not swallows:
                continue
            httpish = names is not None and bool(
                set(names) & HTTP_EXCEPTIONS)
            broad = names is None or "Exception" in (names or [])
            if httpish or (broad and has_http):
                what = ("a bare except" if names is None else
                        "except %s" % ", ".join(names))
                self.add(
                    handler, "warning",
                    "swallowed-request-exception",
                    "%s: pass swallows the failure whole: a "
                    "timeout, a DNS failure and a 500 all "
                    "become indistinguishable from 'no data', "
                    "so an outage looks like an empty result "
                    "and nobody gets paged. At minimum log "
                    "the exception; better, retry with "
                    "backoff or let it propagate" % what)
        if has_http and "ConnectionError" in caught and not (
                set(caught) & {"Timeout", "ConnectTimeout",
                               "ReadTimeout",
                               "RequestException",
                               "TransportError", "Exception"}):
            self.add(
                node, "warning", "narrow-exception-catch",
                "this catches ConnectionError but not "
                "Timeout: in requests, a read timeout raises "
                "ReadTimeout, which is not a ConnectionError, "
                "so the slowest, most likely failure sails "
                "straight past this handler and crashes the "
                "caller. Catch RequestException (the common "
                "base) or add Timeout alongside")
        self.generic_visit(node)

    # Python 3.11+ TryStar shares the shape.
    visit_TryStar = visit_Try

    # -- retry loops ---------------------------------------------------------

    def _check_retry_loop(self, node):
        has_http = False
        has_except = False
        has_jitter_or_backoff = False
        sleeps = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                if self._http_kind(sub):
                    has_http = True
                if _short_name(sub) == "sleep" and sub.args:
                    sleeps.append(sub)
                if _short_name(sub) in ("uniform", "randint",
                                        "random", "jitter"):
                    has_jitter_or_backoff = True
            elif isinstance(sub, ast.ExceptHandler):
                has_except = True
            elif isinstance(sub, ast.AugAssign) and \
                    isinstance(sub.op, ast.Mult):
                has_jitter_or_backoff = True
            elif isinstance(sub, ast.BinOp) and \
                    isinstance(sub.op, ast.Pow):
                has_jitter_or_backoff = True
        if not (has_http and has_except) or \
                has_jitter_or_backoff:
            return
        for sleep in sleeps:
            arg = sleep.args[0]
            if isinstance(arg, ast.Constant) and \
                    isinstance(arg.value, (int, float)):
                self.add(
                    sleep, "warning", "retry-fixed-sleep",
                    "retry loop sleeping a fixed %s second(s) "
                    "between attempts, with no backoff or "
                    "jitter: when the server is struggling, "
                    "every client retries in lockstep and "
                    "keeps it down (a retry storm), and a "
                    "fixed short sleep also burns attempts "
                    "before a brief outage clears. Sleep "
                    "min(cap, base * 2 ** attempt) plus "
                    "random jitter, and honor Retry-After on "
                    "429/503" % arg.value)


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("http-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "http-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="http-traps",
        description="Scan Python for HTTP client mistakes that "
                    "hang forever, silently accept errors, or "
                    "leak secrets: requests/urllib calls with "
                    "no timeout, verify=False, plain http:// "
                    "to real hosts, credentials in URLs and "
                    "headers, .json() with no status check, "
                    "status_code == 200, sessions never "
                    "closed, query strings glued together by "
                    "hand. Exit code: 0 clean (info findings "
                    "don't count), 1 findings, 2 usage "
                    "problems or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="http-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("http-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("http-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
