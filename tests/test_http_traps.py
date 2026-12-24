import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from http_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class SyntaxErrorRule(unittest.TestCase):
    def test_unparseable(self):
        self.assertIn("syntax-error", codes("def broken(:\n"))

    def test_parseable_clean(self):
        self.assertEqual([], codes("x = 1\n"))


class NoTimeout(unittest.TestCase):
    def test_requests_get(self):
        self.assertIn("no-timeout",
                      codes("requests.get('https://a.example')"))

    def test_requests_post(self):
        self.assertIn("no-timeout",
                      codes("requests.post(url, json=p)"))

    def test_session_get(self):
        self.assertIn("no-timeout", codes("session.get(url)"))

    def test_urlopen(self):
        self.assertIn(
            "no-timeout",
            codes("urllib.request.urlopen('https://a.example')"))

    def test_from_import_urlopen(self):
        src = ("from urllib.request import urlopen\n"
               "urlopen('https://a.example')")
        self.assertIn("no-timeout", codes(src))

    def test_aliased_requests(self):
        src = "import requests as rq\nrq.get(url)"
        self.assertIn("no-timeout", codes(src))

    def test_timeout_ok(self):
        self.assertNotIn(
            "no-timeout",
            codes("requests.get(url, timeout=5)"))

    def test_timeout_tuple_ok(self):
        self.assertNotIn(
            "no-timeout",
            codes("requests.get(url, timeout=(3.05, 27))"))

    def test_httpx_default_ok(self):
        # httpx has a 5 second default; no timeout is fine.
        self.assertNotIn("no-timeout",
                         codes("httpx.get('https://a.example')"))

    def test_kwargs_ok(self):
        self.assertNotIn("no-timeout",
                         codes("requests.get(url, **opts)"))

    def test_urlopen_positional_timeout_ok(self):
        self.assertNotIn(
            "no-timeout",
            codes("urllib.request.urlopen(url, None, 10)"))

    def test_generic_get_ok(self):
        self.assertNotIn("no-timeout", codes("cache.get(key)"))


class TimeoutNone(unittest.TestCase):
    def test_requests(self):
        self.assertIn("timeout-none",
                      codes("requests.get(url, timeout=None)"))

    def test_httpx(self):
        self.assertIn("timeout-none",
                      codes("httpx.get(url, timeout=None)"))

    def test_httpx_client_ctor(self):
        self.assertIn(
            "timeout-none",
            codes("client = httpx.Client(timeout=None)"))

    def test_session(self):
        self.assertIn("timeout-none",
                      codes("session.post(url, timeout=None)"))

    def test_real_timeout_ok(self):
        self.assertNotIn("timeout-none",
                         codes("requests.get(url, timeout=30)"))


class VerifyFalse(unittest.TestCase):
    def test_requests(self):
        self.assertIn(
            "verify-false",
            codes("requests.get(url, timeout=5, verify=False)"))

    def test_httpx_client(self):
        self.assertIn("verify-false",
                      codes("c = httpx.Client(verify=False)"))

    def test_session_assignment(self):
        src = ("session = requests.Session()\n"
               "session.verify = False\n"
               "session.close()")
        self.assertIn("verify-false", codes(src))

    def test_ca_bundle_ok(self):
        self.assertNotIn(
            "verify-false",
            codes("requests.get(url, timeout=5, "
                  "verify='/etc/ssl/ca.pem')"))

    def test_verify_true_ok(self):
        self.assertNotIn(
            "verify-false",
            codes("requests.get(url, timeout=5, verify=True)"))


class UnverifiedSslContext(unittest.TestCase):
    def test_create_unverified(self):
        self.assertIn(
            "unverified-ssl-context",
            codes("ctx = ssl._create_unverified_context()"))

    def test_check_hostname(self):
        self.assertIn("unverified-ssl-context",
                      codes("ctx.check_hostname = False"))

    def test_cert_none(self):
        self.assertIn(
            "unverified-ssl-context",
            codes("ctx.verify_mode = ssl.CERT_NONE"))

    def test_default_context_ok(self):
        self.assertNotIn(
            "unverified-ssl-context",
            codes("ctx = ssl.create_default_context()"))

    def test_cert_required_ok(self):
        self.assertNotIn(
            "unverified-ssl-context",
            codes("ctx.verify_mode = ssl.CERT_REQUIRED"))


class SilencedTlsWarning(unittest.TestCase):
    def test_disable_warnings(self):
        self.assertIn("silenced-tls-warning",
                      codes("urllib3.disable_warnings()"))

    def test_filterwarnings(self):
        src = ("warnings.filterwarnings('ignore', "
               "category=InsecureRequestWarning)")
        self.assertIn("silenced-tls-warning", codes(src))

    def test_other_filter_ok(self):
        src = ("warnings.filterwarnings('ignore', "
               "category=DeprecationWarning)")
        self.assertNotIn("silenced-tls-warning", codes(src))


class PlainHttpUrl(unittest.TestCase):
    def test_requests_http(self):
        self.assertIn(
            "plain-http-url",
            codes("requests.get('http://api.example.com/x', "
                  "timeout=5)"))

    def test_url_assignment(self):
        self.assertIn(
            "plain-http-url",
            codes("API_URL = 'http://api.example.com/v1'"))

    def test_base_url(self):
        self.assertIn(
            "plain-http-url",
            codes("c = httpx.Client("
                  "base_url='http://api.example.com')"))

    def test_https_ok(self):
        self.assertNotIn(
            "plain-http-url",
            codes("requests.get('https://api.example.com/x', "
                  "timeout=5)"))

    def test_localhost_ok(self):
        self.assertNotIn(
            "plain-http-url",
            codes("requests.get('http://localhost:8000/h', "
                  "timeout=5)"))

    def test_loopback_ok(self):
        self.assertNotIn(
            "plain-http-url",
            codes("requests.get('http://127.0.0.1:8000/h', "
                  "timeout=5)"))

    def test_printing_url_ok(self):
        self.assertNotIn(
            "plain-http-url",
            codes("print('see http://example.com/docs')"))


class CredentialsInUrl(unittest.TestCase):
    def test_embedded(self):
        self.assertIn(
            "credentials-in-url",
            codes("url = 'https://admin:s3cret@api.example.com'"))

    def test_placeholder_ok(self):
        self.assertNotIn(
            "credentials-in-url",
            codes("url = 'https://user:{password}@api.example.com'"))

    def test_plain_url_ok(self):
        self.assertNotIn(
            "credentials-in-url",
            codes("url = 'https://api.example.com:8443/v1'"))


class HardcodedAuthorization(unittest.TestCase):
    def test_headers_dict(self):
        src = ("requests.get(url, timeout=5, headers="
               "{'Authorization': 'Bearer abc123def456'})")
        self.assertIn("hardcoded-authorization", codes(src))

    def test_assigned_headers(self):
        src = "HEADERS = {'Authorization': 'Bearer abc123def456'}"
        self.assertIn("hardcoded-authorization", codes(src))

    def test_bearer_assignment(self):
        src = "auth_header = 'Bearer abc123def456ghi'"
        self.assertIn("hardcoded-authorization", codes(src))

    def test_env_ok(self):
        src = ("headers = {'Authorization': "
               "'Bearer ' + os.environ['API_TOKEN']}")
        self.assertNotIn("hardcoded-authorization", codes(src))

    def test_placeholder_ok(self):
        src = "HEADERS = {'Authorization': 'Bearer <your-token>'}"
        self.assertNotIn("hardcoded-authorization", codes(src))


class HardcodedApiKey(unittest.TestCase):
    def test_assignment(self):
        self.assertIn(
            "hardcoded-api-key",
            codes("API_KEY = 'sk-live-0123456789abcdef'"))

    def test_header(self):
        src = ("requests.get(url, timeout=5, headers="
               "{'X-Api-Key': '0123456789abcdef'})")
        self.assertIn("hardcoded-api-key", codes(src))

    def test_params(self):
        src = ("requests.get(url, timeout=5, params="
               "{'api_key': '0123456789abcdef'})")
        self.assertIn("hardcoded-api-key", codes(src))

    def test_env_ok(self):
        self.assertNotIn(
            "hardcoded-api-key",
            codes("API_KEY = os.environ['API_KEY']"))

    def test_short_value_ok(self):
        self.assertNotIn("hardcoded-api-key",
                         codes("API_KEY = 'test'"))


class HardcodedBasicAuth(unittest.TestCase):
    def test_auth_tuple(self):
        src = ("requests.get(url, timeout=5, "
               "auth=('bot', 'correct-horse'))")
        self.assertIn("hardcoded-basic-auth", codes(src))

    def test_http_basic_auth(self):
        src = "auth = HTTPBasicAuth('bot', 'correct-horse')"
        self.assertIn("hardcoded-basic-auth", codes(src))

    def test_env_ok(self):
        src = ("requests.get(url, timeout=5, auth="
               "('bot', os.environ['PW']))")
        self.assertNotIn("hardcoded-basic-auth", codes(src))


class BasicAuthOverHttp(unittest.TestCase):
    def test_auth_http(self):
        src = ("requests.get('http://api.example.com/a', "
               "auth=(user, password), timeout=5)")
        self.assertIn("basic-auth-over-http", codes(src))

    def test_auth_https_ok(self):
        src = ("requests.get('https://api.example.com/a', "
               "auth=(user, password), timeout=5)")
        self.assertNotIn("basic-auth-over-http", codes(src))

    def test_auth_localhost_ok(self):
        src = ("requests.get('http://localhost:8000/a', "
               "auth=(user, password), timeout=5)")
        self.assertNotIn("basic-auth-over-http", codes(src))


class ManualJsonDumps(unittest.TestCase):
    def test_data_dumps(self):
        src = ("requests.post(url, data=json.dumps(p), "
               "timeout=5)")
        self.assertIn("manual-json-dumps", codes(src))

    def test_data_variable(self):
        src = ("body = json.dumps(p)\n"
               "requests.post(url, data=body, timeout=5)")
        self.assertIn("manual-json-dumps", codes(src))

    def test_json_kwarg_ok(self):
        src = "requests.post(url, json=p, timeout=5)"
        self.assertNotIn("manual-json-dumps", codes(src))

    def test_form_data_ok(self):
        src = ("requests.post(url, data={'a': '1'}, "
               "timeout=5)")
        self.assertNotIn("manual-json-dumps", codes(src))


class JsonWithoutStatusCheck(unittest.TestCase):
    def test_chained(self):
        src = "data = requests.get(url, timeout=5).json()"
        self.assertIn("json-without-status-check", codes(src))

    def test_unchecked_var(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "data = resp.json()")
        self.assertIn("json-without-status-check", codes(src))

    def test_raise_for_status_ok(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "resp.raise_for_status()\n"
               "data = resp.json()")
        self.assertNotIn("json-without-status-check", codes(src))

    def test_ok_check_ok(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "if resp.ok:\n"
               "    data = resp.json()")
        self.assertNotIn("json-without-status-check", codes(src))

    def test_unknown_receiver_ok(self):
        self.assertNotIn("json-without-status-check",
                         codes("data = payload.json()"))


class Status200Only(unittest.TestCase):
    def test_eq_200(self):
        self.assertIn("status-200-only",
                      codes("if resp.status_code == 200:\n"
                            "    pass"))

    def test_neq_200(self):
        self.assertIn("status-200-only",
                      codes("if resp.status_code != 200:\n"
                            "    raise SystemExit"))

    def test_range_ok(self):
        self.assertNotIn(
            "status-200-only",
            codes("if 200 <= resp.status_code < 300:\n"
                  "    pass"))

    def test_other_code_ok(self):
        self.assertNotIn("status-200-only",
                         codes("if resp.status_code == 404:\n"
                               "    pass"))


class StatusCodeTruthiness(unittest.TestCase):
    def test_if_status_code(self):
        self.assertIn("status-code-truthiness",
                      codes("if resp.status_code:\n    pass"))

    def test_if_not_status_code(self):
        self.assertIn("status-code-truthiness",
                      codes("if not resp.status_code:\n    pass"))

    def test_if_ok_ok(self):
        self.assertNotIn("status-code-truthiness",
                         codes("if resp.ok:\n    pass"))


class RequestsInLoop(unittest.TestCase):
    def test_for_loop(self):
        src = ("for i in ids:\n"
               "    requests.get(url, timeout=5)")
        self.assertIn("requests-in-loop", codes(src))

    def test_while_loop(self):
        src = ("while queue:\n"
               "    httpx.get(url)")
        self.assertIn("requests-in-loop", codes(src))

    def test_session_in_loop_ok(self):
        src = ("with requests.Session() as session:\n"
               "    for i in ids:\n"
               "        session.get(url, timeout=5)")
        self.assertNotIn("requests-in-loop", codes(src))

    def test_outside_loop_ok(self):
        self.assertNotIn("requests-in-loop",
                         codes("requests.get(url, timeout=5)"))


class SessionNotClosed(unittest.TestCase):
    def test_session(self):
        self.assertIn("session-not-closed",
                      codes("session = requests.Session()"))

    def test_httpx_client(self):
        self.assertIn("session-not-closed",
                      codes("client = httpx.Client()"))

    def test_with_ok(self):
        src = "with requests.Session() as session:\n    pass"
        self.assertNotIn("session-not-closed", codes(src))

    def test_close_ok(self):
        src = ("session = requests.Session()\n"
               "session.get(url, timeout=5)\n"
               "session.close()")
        self.assertNotIn("session-not-closed", codes(src))

    def test_returned_ok(self):
        src = ("def make():\n"
               "    session = requests.Session()\n"
               "    return session")
        self.assertNotIn("session-not-closed", codes(src))


class StreamedResponseNotClosed(unittest.TestCase):
    def test_streamed(self):
        src = ("resp = requests.get(url, stream=True, "
               "timeout=5)")
        self.assertIn("streamed-response-not-closed", codes(src))

    def test_with_ok(self):
        src = ("with requests.get(url, stream=True, "
               "timeout=5) as resp:\n    pass")
        self.assertNotIn("streamed-response-not-closed",
                         codes(src))

    def test_close_ok(self):
        src = ("resp = requests.get(url, stream=True, "
               "timeout=5)\nresp.close()")
        self.assertNotIn("streamed-response-not-closed",
                         codes(src))

    def test_not_streamed_ok(self):
        src = "resp = requests.get(url, timeout=5)"
        self.assertNotIn("streamed-response-not-closed",
                         codes(src))


class QueryStringConcat(unittest.TestCase):
    def test_fstring(self):
        src = ("requests.get(f'https://a.example/s?q={q}', "
               "timeout=5)")
        self.assertIn("query-string-concat", codes(src))

    def test_concat(self):
        src = ("requests.get('https://a.example/s?q=' + q, "
               "timeout=5)")
        self.assertIn("query-string-concat", codes(src))

    def test_url_assignment(self):
        src = "url = base + '?page=' + str(page)"
        self.assertIn("query-string-concat", codes(src))

    def test_params_ok(self):
        src = ("requests.get('https://a.example/s', "
               "params={'q': q}, timeout=5)")
        self.assertNotIn("query-string-concat", codes(src))

    def test_quoted_ok(self):
        src = ("requests.get('https://a.example/s?q=' + "
               "quote(q), timeout=5)")
        self.assertNotIn("query-string-concat", codes(src))

    def test_path_fstring_ok(self):
        src = ("requests.get(f'https://a.example/users/{uid}', "
               "timeout=5)")
        self.assertNotIn("query-string-concat", codes(src))


class SwallowedRequestException(unittest.TestCase):
    def test_request_exception_pass(self):
        src = ("try:\n"
               "    requests.get(url, timeout=5)\n"
               "except RequestException:\n"
               "    pass")
        self.assertIn("swallowed-request-exception", codes(src))

    def test_bare_except_pass(self):
        src = ("try:\n"
               "    requests.get(url, timeout=5)\n"
               "except:\n"
               "    pass")
        self.assertIn("swallowed-request-exception", codes(src))

    def test_logged_ok(self):
        src = ("try:\n"
               "    requests.get(url, timeout=5)\n"
               "except RequestException as exc:\n"
               "    log.warning('failed: %s', exc)")
        self.assertNotIn("swallowed-request-exception",
                         codes(src))

    def test_unrelated_pass_ok(self):
        src = ("try:\n"
               "    int(text)\n"
               "except ValueError:\n"
               "    pass")
        self.assertNotIn("swallowed-request-exception",
                         codes(src))


class NarrowExceptionCatch(unittest.TestCase):
    def test_connection_only(self):
        src = ("try:\n"
               "    requests.get(url, timeout=5)\n"
               "except ConnectionError:\n"
               "    log.warning('down')")
        self.assertIn("narrow-exception-catch", codes(src))

    def test_with_timeout_ok(self):
        src = ("try:\n"
               "    requests.get(url, timeout=5)\n"
               "except (ConnectionError, Timeout):\n"
               "    log.warning('down')")
        self.assertNotIn("narrow-exception-catch", codes(src))

    def test_request_exception_ok(self):
        src = ("try:\n"
               "    requests.get(url, timeout=5)\n"
               "except RequestException:\n"
               "    log.warning('down')")
        self.assertNotIn("narrow-exception-catch", codes(src))


class IterContent(unittest.TestCase):
    def test_no_stream(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "for chunk in resp.iter_content(8192):\n"
               "    pass")
        self.assertIn("iter-content-no-stream", codes(src))

    def test_stream_ok(self):
        src = ("with requests.get(url, stream=True, "
               "timeout=5) as resp:\n"
               "    for chunk in resp.iter_content(8192):\n"
               "        pass")
        self.assertNotIn("iter-content-no-stream", codes(src))

    def test_no_chunk_size(self):
        src = ("resp = requests.get(url, stream=True, "
               "timeout=5)\n"
               "for chunk in resp.iter_content():\n"
               "    pass\nresp.close()")
        self.assertIn("iter-content-chunk-size", codes(src))

    def test_chunk_one(self):
        src = "for chunk in resp.iter_content(chunk_size=1):\n    pass"
        self.assertIn("iter-content-chunk-size", codes(src))

    def test_real_chunk_ok(self):
        src = ("for chunk in resp.iter_content("
               "chunk_size=8192):\n    pass")
        self.assertNotIn("iter-content-chunk-size", codes(src))


class WholeResponseContent(unittest.TestCase):
    def test_write_content(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "with open(path, 'wb') as fh:\n"
               "    fh.write(resp.content)")
        self.assertIn("whole-response-content", codes(src))

    def test_write_bytes_content(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "Path(path).write_bytes(resp.content)")
        self.assertIn("whole-response-content", codes(src))

    def test_chunked_ok(self):
        src = ("with requests.get(url, stream=True, "
               "timeout=5) as resp:\n"
               "    with open(path, 'wb') as fh:\n"
               "        for chunk in resp.iter_content(8192):\n"
               "            fh.write(chunk)")
        self.assertNotIn("whole-response-content", codes(src))


class ApparentEncoding(unittest.TestCase):
    def test_apparent(self):
        self.assertIn(
            "apparent-encoding",
            codes("resp.encoding = resp.apparent_encoding"))

    def test_explicit_ok(self):
        self.assertNotIn("apparent-encoding",
                         codes("resp.encoding = 'utf-8'"))


class TextModeResponseWrite(unittest.TestCase):
    def test_content_to_text(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "with open(path, 'w') as fh:\n"
               "    fh.write(resp.content)")
        self.assertIn("text-mode-response-write", codes(src))

    def test_text_to_binary(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "with open(path, 'wb') as fh:\n"
               "    fh.write(resp.text)")
        self.assertIn("text-mode-response-write", codes(src))

    def test_write_text_content(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "Path(path).write_text(resp.content)")
        self.assertIn("text-mode-response-write", codes(src))

    def test_content_to_binary_ok(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "with open(path, 'wb') as fh:\n"
               "    fh.write(resp.content)")
        self.assertNotIn("text-mode-response-write", codes(src))

    def test_text_to_text_ok(self):
        src = ("resp = requests.get(url, timeout=5)\n"
               "with open(path, 'w', encoding='utf-8') as fh:\n"
               "    fh.write(resp.text)")
        self.assertNotIn("text-mode-response-write", codes(src))


class RetryFixedSleep(unittest.TestCase):
    def test_fixed_sleep(self):
        src = ("for attempt in range(5):\n"
               "    try:\n"
               "        return requests.get(url, timeout=5)\n"
               "    except RequestException:\n"
               "        time.sleep(1)")
        self.assertIn("retry-fixed-sleep", codes(src))

    def test_backoff_ok(self):
        src = ("for attempt in range(5):\n"
               "    try:\n"
               "        return requests.get(url, timeout=5)\n"
               "    except RequestException:\n"
               "        time.sleep(2 ** attempt)")
        self.assertNotIn("retry-fixed-sleep", codes(src))

    def test_jitter_ok(self):
        src = ("for attempt in range(5):\n"
               "    try:\n"
               "        return requests.get(url, timeout=5)\n"
               "    except RequestException:\n"
               "        time.sleep(random.uniform(0, 1))")
        self.assertNotIn("retry-fixed-sleep", codes(src))

    def test_polling_no_except_ok(self):
        src = ("while True:\n"
               "    requests.get(url, timeout=5)\n"
               "    time.sleep(60)")
        self.assertNotIn("retry-fixed-sleep", codes(src))


class Cli(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "clean.py",
                "import requests\n"
                "resp = requests.get("
                "'https://api.example.com', timeout=5)\n"
                "resp.raise_for_status()\n"
                "data = resp.json()\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s)", out)

    def test_findings_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              "requests.get(url)\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("no-timeout", out)
        self.assertIn("1 file(s)", out)

    def test_missing_file_exit_2(self):
        rc, _, err = run_cli(["/nonexistent/nope.py"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_no_paths_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(2, ctx.exception.code)

    def test_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              "requests.get(url, verify=False)\n")
            rc, out, _ = run_cli(["--format", "json", path])
        self.assertEqual(1, rc)
        payload = json.loads(out)
        self.assertEqual(1, payload["files"])
        found = [f["code"] for f in payload["findings"]]
        self.assertIn("verify-false", found)
        self.assertEqual(payload["summary"]["error"], 1)

    def test_stdin(self):
        rc, out, _ = run_cli(["-"], stdin_text="requests.get(url)\n")
        self.assertEqual(1, rc)
        self.assertIn("<stdin>:1:", out)

    def test_stdin_clean(self):
        rc, out, _ = run_cli(["-"], stdin_text="x = 1\n")
        self.assertEqual(0, rc)

    def test_directory_scan_skips_junk(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "a.py", "requests.get(url)\n")
            junk = os.path.join(tmp, "__pycache__")
            os.makedirs(junk)
            self.write(junk, "b.py", "requests.get(url)\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("1 file(s)", out)

    def test_scan_file_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              "requests.get(url)\n")
            findings = scan_file(path)
        self.assertEqual(["no-timeout"],
                         [f.code for f in findings])


if __name__ == "__main__":
    unittest.main()
