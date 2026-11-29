"""Execute the /aaut/verify/ap routing shim in Node with a minimal fake browser.

The shim's URL rewriting only exists as JavaScript, so asserting on the generated
source can't catch routing bugs. ``run_shim`` runs the injected script, then feeds
URLs through the wrapped ``XMLHttpRequest.open`` and ``fetch`` and reports what each
request was rewritten to, plus the address bar after the shim ran.
"""

import json
import re
import shutil
import subprocess  # nosec B404 - runs the local node binary on test-generated input

import pytest

_HARNESS = r"""
const [code, startHref, urls] = JSON.parse(require("fs").readFileSync(0, "utf8"));
let href = startHref;
const location = {
  get href() { return href; },
  get pathname() { return new URL(href).pathname; },
  get hostname() { return new URL(href).hostname; },
};
const history = { state: null, replaceState(s, t, u) { href = new URL(u, href).href; } };
const sent = { xhr: [], fetch: [], beacon: [], submit: [] };
function XMLHttpRequest() {}
XMLHttpRequest.prototype.open = function (m, u) { this._sent = String(u); sent.xhr.push(this._sent); };
Object.defineProperty(XMLHttpRequest.prototype, "responseURL", {
  get() { return "browser-saw:" + this._sent; }, configurable: true,
});
class Request { constructor(u) { this.url = String(u); } }
const window = {
  fetch(i) {
    sent.fetch.push(typeof i === "string" ? i : i.url);
    return Promise.resolve({ url: "browser-saw" });
  },
};
const navigator = { sendBeacon(u) { sent.beacon.push(String(u)); return true; } };
function HTMLFormElement() {}
HTMLFormElement.prototype.submit = function () { sent.submit.push(this.getAttribute("action")); };
const listeners = [];
const document = { addEventListener(type, fn) { listeners.push([type, fn]); } };
function form(action) {
  const f = Object.create(HTMLFormElement.prototype);
  f.tagName = "FORM";
  f._attrs = { action };
  f.getAttribute = (k) => (k in f._attrs ? f._attrs[k] : null);
  f.setAttribute = (k, v) => { f._attrs[k] = v; };
  return f;
}
new Function("window", "location", "history", "XMLHttpRequest", "Request", "navigator",
             "HTMLFormElement", "document", code)(
  window, location, history, XMLHttpRequest, Request, navigator, HTMLFormElement, document);
(async () => {
  const out = { href, xhr: [], responseURL: [], fetch: [], fetchRequest: [], fetchUrl: [],
                beacon: [], formSubmit: [], formEvent: [] };
  for (const u of urls) {
    const x = new XMLHttpRequest();
    x.open("GET", u);
    out.responseURL.push(x.responseURL);
  }
  out.xhr = sent.xhr.splice(0);
  for (const u of urls) out.fetchUrl.push((await window.fetch(u)).url);
  out.fetch = sent.fetch.splice(0);
  for (const u of urls) await window.fetch(new Request(u));
  out.fetchRequest = sent.fetch.splice(0);
  for (const u of urls) navigator.sendBeacon(u, "");
  out.beacon = sent.beacon.splice(0);
  for (const u of urls) form(u).submit();
  out.formSubmit = sent.submit.splice(0);
  for (const u of urls) {  // a submit event (e.g. a user pressing the form's button)
    const f = form(u);
    for (const [type, fn] of listeners) if (type === "submit") fn({ target: f });
    out.formEvent.push(f.getAttribute("action"));
  }
  process.stdout.write(JSON.stringify(out));
})();
"""

_SHIM_RE = re.compile(r"<script>(\(function\(\)\{var pp=.*?\}\)\(\);)</script>", re.S)


def run_shim(html: str, href: str, urls: list) -> dict:
    """Run the shim injected into ``html`` at ``href``; return rewritten URLs.

    Returns the address bar after the shim ran (``href``) and, with one entry per input
    URL in order, what each was actually sent as via ``xhr``, ``fetch`` (string),
    ``fetchRequest`` (``Request`` object), ``beacon``, ``formSubmit`` (``form.submit()``)
    and ``formEvent`` (a submit event); plus ``responseURL`` (what page code reads
    back from the XHR) and ``fetchUrl`` (``response.url`` seen by page code).
    """
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the injected JavaScript")
    match = _SHIM_RE.search(html)
    assert match, "routing shim not found in page"
    result = subprocess.run(  # nosec B603 - fixed argv, input is test data
        [node, "-e", _HARNESS],
        input=json.dumps([match.group(1), href, urls]),
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(result.stdout)
