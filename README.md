# http-traps

The nightly sync job did not crash. It just never finished. A
vendor's API server accepted the TCP connection, sent half a
response, and then went quiet -- and `requests.get(url)` with no
`timeout=` waits forever in exactly that situation, because
requests has no default timeout at all. The process sat there for
three days, holding a lock, looking for all the world like a job
that was still working. Nobody got paged, because nothing had
technically failed.

The quieter versions are worse, because they never raise either.
`verify=False` turns off TLS certificate checking, so any machine
that can get between you and the server can read your
`Authorization` header and rewrite the response. `resp.json()`
with no status check parses a 500's error page as if it were
data. `status_code == 200` rejects the 201 your POST actually
returns. A query string glued together with `+` breaks the first
time a search term contains an `&`. `except RequestException:
pass` makes an outage indistinguishable from an empty result
set. And an API key typed straight into a headers dict is in your
git history forever, however quickly you delete the line.

http-traps parses Python source with the standard library `ast`
module and flags the shapes that produce those bugs, explaining
in plain English what actually happens on the wire and what to
do instead -- usually `timeout=(3.05, 27)`, a `Session` reused
in a loop and closed with `with`, `json=` instead of
hand-serialized bodies, `raise_for_status()` before `.json()`,
and secrets read from the environment. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker or a linter. It
does not know your types or where your values came from; it
knows names and literal shapes. `requests.get`, `httpx.get`,
`urllib.request.urlopen` and a variable called `session` get
HTTP rules, a variable called `x` mostly does not, and
`http://localhost:8000`, `timeout=5` and `verify="/path/to/ca.pem"`
are left alone because all three are fine. httpx calls without
`timeout=` are also left alone -- httpx defaults to 5 seconds;
only an explicit `timeout=None` that removes that safety net is
flagged.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/http-traps
http-traps vendor_sync.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/http-traps
cd http-traps
python3 -m http_traps vendor_sync.py
```

## What it looks like

There's a deliberately trap-laden vendor sync script in
`examples/`. Checking it (output trimmed) gives:

```console
$ http-traps examples/vendor_sync.py
...
examples/vendor_sync.py:19: error hardcoded-api-key: API_KEY assigned a literal secret in the source: it is in every clone and in git history even after you delete the line, so treat it as published and rotate it. Read it from the environment: os.environ['API_KEY']
...
examples/vendor_sync.py:27: warning no-timeout: requests.get() with no timeout=: requests has no default timeout, so if the server accepts the connection and then stalls -- half a response, a dead load balancer, a hung backend -- this call waits forever and the job looks alive while doing nothing. Pass timeout=(3.05, 27) (connect, read) so a stuck peer becomes an exception you can log and retry
...
examples/vendor_sync.py:33: error verify-false: verify=False switches off TLS certificate checking: the connection is still encrypted, but to whoever answers -- any machine that can redirect the traffic can present any certificate, read your Authorization header and rewrite the response, and nothing will complain. Leave verification on; for a private CA pass verify='/path/to/ca-bundle.pem' instead
...
examples/vendor_sync.py:34: warning status-200-only: status_code compared to exactly 200: plenty of successful responses are not 200 -- 201 Created from a POST, 202 Accepted, 204 No Content -- and this check treats them all as failures (or, with !=, raises on success). Use raise_for_status(), resp.ok, or 200 <= status_code < 300
...
examples/vendor_sync.py:83: warning iter-content-chunk-size: iter_content() with no chunk_size: requests defaults to chunk_size=1, so this loop runs once per byte -- a 10 MB download becomes ten million iterations and crawls. Pass a real size: iter_content(chunk_size=8192) (or 65536 for big files)
...
examples/vendor_sync.py:105: warning retry-fixed-sleep: retry loop sleeping a fixed 1 second(s) between attempts, with no backoff or jitter: when the server is struggling, every client retries in lockstep and keeps it down (a retry storm), and a fixed short sleep also burns attempts before a brief outage clears. Sleep min(cap, base * 2 ** attempt) plus random jitter, and honor Retry-After on 429/503
...
http-traps: 1 file(s), 13 error(s), 24 warning(s), 0 info
```

## Usage

```bash
http-traps vendor_sync.py              # one file
http-traps a.py b.py                   # several
http-traps src/                        # a directory: *.py, recursively
http-traps - < vendor_sync.py          # stdin
http-traps --format json vendor_sync.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files. That
makes it easy to drop into CI or a pre-commit hook. A file that
does not parse is reported as a `syntax-error` finding rather
than silently skipped. Directory scans skip `.git`,
`__pycache__`, `venv`/`.venv` and friends.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `no-timeout` | warning | `requests.*` / `session.*` / `urllib.request.urlopen` with no `timeout=`: neither library has a default, so a server that stalls mid-response hangs the call forever. httpx is left alone (5s default), as are `**kwargs` |
| `timeout-none` | error | `timeout=None` spelled out, including `httpx.Client(timeout=None)` removing httpx's 5-second default: wait forever, on purpose |
| `verify-false` | error | `verify=False` on a request, a client, or `session.verify = False` for every later request: any certificate is accepted, so a machine in the middle can read headers and rewrite responses. A CA bundle path is fine |
| `unverified-ssl-context` | error | `ssl._create_unverified_context()`, `check_hostname = False`, `verify_mode = ssl.CERT_NONE`: the same switched-off verification, one layer down |
| `silenced-tls-warning` | warning | `urllib3.disable_warnings()` or filtering out `InsecureRequestWarning`: silencing the one alarm that fires on unverified requests |
| `plain-http-url` | warning | An `http://` literal to a real host in a request, a `base_url=`, or a URL-named assignment: path, query, headers and body cross the network readable and rewritable. Localhost, loopback and `.local` are fine; merely printing a URL is not flagged |
| `credentials-in-url` | error | `https://user:password@host` literals: the password is in git history, and URLs get copied into logs whole. Placeholders like `{password}` are left alone |
| `hardcoded-authorization` | error | A literal `Bearer ...` / `Basic ...` token in an `Authorization` header or assignment: in every clone and in history, rotate it and read it from the environment |
| `hardcoded-api-key` | error | Literal API keys in `X-Api-Key`-style headers, `api_key=` query params (which also land in server logs), or `API_KEY = "..."` assignments |
| `hardcoded-basic-auth` | error | `auth=("bot", "password")` or `HTTPBasicAuth("bot", "password")` with the password typed into the source |
| `basic-auth-over-http` | error | `auth=` or a Basic header sent to a plain `http://` URL: base64 is an encoding, not encryption, so the credentials are readable on the wire |
| `manual-json-dumps` | warning | `data=json.dumps(payload)`: serializes the body but sets no `Content-Type: application/json`, so APIs reject it or parse it as form data. `json=payload` does both |
| `json-without-status-check` | warning | `requests.get(...).json()` chained, or `resp.json()` with no `raise_for_status()` / status check on `resp` in the file: a 500's HTML page raises a decode error that hides the real failure |
| `status-200-only` | warning | `status_code == 200` / `!= 200`: 201, 202 and 204 are successes too, and this check calls them failures. `resp.ok` or a 2xx range says what you mean |
| `status-code-truthiness` | warning | `if resp.status_code:` is true for 404 and 500 too -- a status code is a non-zero integer, so the failure branch is dead code |
| `requests-in-loop` | warning | Module-level `requests.*` / `httpx.*` inside a loop: a fresh TCP+TLS handshake per item, no keep-alive, socket churn. Reuse one `Session`/`Client` outside the loop |
| `session-not-closed` | warning | `session = requests.Session()` / `httpx.Client()` never closed and not a context manager in this file: the connection pool lingers until GC. Returned sessions are left alone |
| `streamed-response-not-closed` | warning | `resp = requests.get(..., stream=True)` never closed: the connection stays checked out of the pool, so an early break or exception leaks it and later requests stall |
| `query-string-concat` | warning | `f"...?q={q}"` or `url + "?page=" + str(page)` with no quoting: the first `&`, `=`, `#` or space in a value silently changes the request. `params={...}` encodes for you; path-only f-strings are left alone |
| `swallowed-request-exception` | warning | `except RequestException: pass` (or a bare `except: pass` around a request): timeouts, DNS failures and 500s become indistinguishable from "no data" |
| `narrow-exception-catch` | warning | Catching `ConnectionError` around a request but not `Timeout`: a read timeout raises `ReadTimeout`, which is not a `ConnectionError`, and sails past the handler |
| `iter-content-no-stream` | warning | `iter_content()` / `iter_lines()` on a response fetched without `stream=True`: the whole body was already downloaded into memory, so the chunking saves nothing |
| `iter-content-chunk-size` | warning | `iter_content()` with no `chunk_size`: requests defaults to 1, so the loop runs once per byte and a 10 MB download crawls |
| `whole-response-content` | warning | Writing `response.content` in one piece: the entire body sits in RAM before the write. Stream downloads chunk by chunk instead |
| `apparent-encoding` | warning | `resp.encoding = resp.apparent_encoding`: statistical charset guessing that is slow, wrong on short bodies, and overrides what the server declared |
| `text-mode-response-write` | error | `open(path, "w").write(resp.content)` or the mirror image with `"wb"` and `resp.text`: a `TypeError`, usually after the download already happened |
| `retry-fixed-sleep` | warning | A retry loop (request + `except`) sleeping a fixed literal between attempts, with no backoff or jitter: every client retries in lockstep and keeps a struggling server down. `2 ** attempt` and jittered sleeps are left alone |

## What it is not

It is not a security audit, a load tester, or a substitute for
reading your HTTP client's docs. It will not tell you whether
your timeout budget fits your p99 latency, whether your retry
policy respects the API's rate limits, or whether the token in
your environment was already leaked last year. It finds the
places where the code leaves a hang, a silent failure, or a
secret lying in plain sight, and explains what each one costs.

## Limitations

Honest ones, so you know where the edges are:

- Detection is name- and shape-based only. It never imports or
  executes scanned code, has no types and no dataflow, and
  follows no imports into other files. `requests.get` (including
  `import requests as rq`), `httpx`, `urllib.request.urlopen`,
  and receivers named `session`/`client`/`api_client` get HTTP
  rules; a client hiding behind a name like `x` or a wrapper
  three modules away is invisible, and a non-HTTP object that
  happens to be called `session` can draw a finding you have to
  dismiss by eye.
- Variable tracking is deliberately crude and whole-file: a
  response assigned `requests.get(...)` anywhere counts as that
  response, one `resp.raise_for_status()` anywhere silences
  `json-without-status-check` for every `resp`, and reusing one
  name for two sessions or file handles can produce -- or hide
  -- a finding. There are no scopes or branch analysis.
- Only literal shapes are second-guessed. A URL, token or
  timeout that arrives through a variable, a constant, or
  `**kwargs` is accepted as deliberate (`timeout=TIMEOUT`,
  `verify=CA_BUNDLE`, `headers=build_headers()`), even if the
  constant says `None` or `False` in another file. The one
  exception is a plain string assignment in the same file,
  which is resolved one hop for URL checks.
- Secret detection is a shape check, not an entropy scan: it
  fires on credential-shaped literals in credential-shaped
  places and ignores placeholders (`{password}`, `<your-token>`,
  `changeme`), but a real key in a variable called `config_blob`
  slips past, and a long fake key in a test fixture still draws
  a finding. Treat findings as prompts to show the secret comes
  from the environment, not as verdicts.
- `retry-fixed-sleep` only fires when a loop contains a request,
  an `except`, and a literal `sleep(...)`, with no `**`, `*=`,
  or randomness anywhere in the loop. A polling loop with an
  `except` can look like a retry loop to it, and a retry loop
  that computes its sleep in a helper is invisible.
- aiohttp and other async clients are not covered yet; the rules
  are built around requests, httpx, and urllib.
- Only `*.py` files are picked up when scanning a directory.
  Notebooks and templates have to be extracted first -- or piped
  in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual HTTP behavior -- what happens on the
wire, and when -- plus the fix. Rules that would fire on
ordinary code that merely mentions a URL will be asked to narrow
themselves by name or shape first; keeping false positives low
is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
