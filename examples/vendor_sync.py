"""Nightly vendor sync -- deliberately trap-laden, do not copy.

Every function here does something that works in testing and
bites later: the job that hangs forever, the token in git
history, the 201 treated as a failure. Run http-traps on this
file to see each one explained.
"""

import json
import ssl
import time
import urllib.request
import urllib3
import warnings

import requests
from requests.exceptions import ConnectionError, RequestException

API_KEY = "sk-live-9f27c1ab44de08f3a2"
BASE = "http://vendors.example.com/api"
HEADERS = {"Authorization": "Bearer abc123def456ghi789"}


def fetch_orders():
    # No timeout: if the vendor stalls mid-response, this
    # waits forever and the nightly job never finishes.
    orders = requests.get(BASE + "/orders")
    return orders.json()


def fetch_customer(customer_id):
    url = f"https://vendors.example.com/customers?q={customer_id}&full=1"
    resp = requests.get(url, timeout=None, verify=False)
    if resp.status_code == 200:
        return resp.json()
    return None


def push_invoice(payload):
    resp = requests.post(
        "https://admin:s3cretpass@vendors.example.com/invoices",
        data=json.dumps(payload),
        headers={"X-Api-Key": "key-0123456789abcdef"},
        auth=("sync-bot", "correct-horse-battery"),
        timeout=30,
    )
    if resp.status_code:
        print("sent")
    return resp


def legacy_ping():
    ctx = ssl._create_unverified_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen(
        "http://status.example.com/health", context=ctx)


def sync_all(ids):
    urllib3.disable_warnings()
    warnings.filterwarnings("ignore",
                            category=urllib3.exceptions
                            .InsecureRequestWarning)
    session = requests.Session()
    session.verify = False
    results = []
    for item_id in ids:
        # A fresh connection per item, and errors vanish.
        try:
            r = requests.get(
                "https://vendors.example.com/items/" + str(item_id),
                timeout=10)
            results.append(r.json())
        except RequestException:
            pass
    return results


def download_report(path):
    resp = requests.get("https://vendors.example.com/report.csv",
                        timeout=60)
    for chunk in resp.iter_content():
        pass
    with open(path, "w") as out_fh:
        out_fh.write(resp.content)
    resp.encoding = resp.apparent_encoding
    return resp.text


def download_archive(path):
    download = requests.get(
        "https://vendors.example.com/archive.zip",
        stream=True, timeout=60)
    with open(path, "wb") as fh:
        fh.write(download.content)
    return path


def fetch_with_retry(url):
    for attempt in range(5):
        try:
            return requests.get(url, timeout=10)
        except ConnectionError:
            time.sleep(1)
    return None


def basic_over_http(user, password):
    return requests.get("http://vendors.example.com/account",
                        auth=(user, password), timeout=10)


def local_dev():
    # This one is fine: localhost over http, real timeout,
    # status checked before parsing.
    resp = requests.get("http://localhost:8000/health",
                        timeout=5)
    resp.raise_for_status()
    return resp.json()
