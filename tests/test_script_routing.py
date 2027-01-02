"""Tests for ScriptRoutingInterceptor, run in a real headless browser where there is one."""

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path

import httpx
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL

from authcaptureproxy import AuthCaptureProxy, BaseInterceptor, ScriptRoutingInterceptor

SITE = "https://login.example.com"
HTML = {"Content-Type": "text/html; charset=utf-8"}
NAVIGATE = {"Sec-Fetch-Mode": "navigate"}
BROWSER = os.environ.get("CHROME_PATH") or next(
    (
        path
        for path in (
            shutil.which("google-chrome"),
            shutil.which("chromium"),
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        )
        if path and Path(path).exists()
    ),
    None,
)

# Each check makes one request from JavaScript, and the site must receive the given path.
PAGE = r"""<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><script>
const site = "https://login.example.com", out = {};
const loaded = (tag, set) => new Promise((done) => {
  const e = document.createElement(tag);
  e.onload = () => done("loaded"); e.onerror = () => done("failed");
  set(e); document.body.append(e);
});
const text = async (...a) => (await fetch(...a)).text();
const xhr = (m, u, b) => new Promise((done) => {
  const x = new XMLHttpRequest(); x.open(m, u);
  x.onload = () => done(x.responseText); x.onerror = () => done("failed"); x.send(b);
});
const checks = {
  fetch_root: () => text("/api/root?q=1"),
  fetch_relative: () => text("relative"),
  fetch_absolute: () => text(site + "/api/absolute"),
  fetch_url_object: () => text(new URL("/api/url", site)),
  fetch_request_with_body: () => text(new Request("/api/request", {method: "POST", body: "R"})),
  fetch_already_proxied: () => text(location.origin + MOUNT + "/api/proxied"),
  xhr_root: () => xhr("POST", "/api/xhr", "X"),
  beacon: () => String(navigator.sendBeacon("/api/beacon", "B")),
  script_property: () => loaded("script", (e) => { e.src = "/js/property.js"; }),
  script_attribute: () => loaded("script", (e) => e.setAttribute("SRC", "/js/attribute.js")),
  stylesheet: () => loaded("link", (e) => { e.rel = "stylesheet"; e.href = "/css/a.css"; }),
  image: () => loaded("img", (e) => { e.src = "/img/a.svg"; }),
  worker: () => new Promise((done) => {
    const w = new Worker("/js/worker.js");
    w.onmessage = (m) => done(m.data); w.onerror = () => done("failed");
  }),
  request_type: () => String(new Request("/x") instanceof Request),
  other_host: () => new Request("https://cdn.example.net/x").url,
  data_url: () => text("data:text/plain,hi"),
  trusted_script: () => loaded("script", (e) => {
    e.src = trustedTypes.createPolicy("page", {createScriptURL: (u) => u}).createScriptURL("/js/trusted.js");
  }),
  empty_frame: () => { const f = document.createElement("iframe"); f.src = ""; return f.getAttribute("src"); },
  native: () => [fetch.name, fetch.length, /native code/.test(String(fetch))].join(),
  stop: () => new Request("/stop").url,
  search: () => location.search,
  push_state: () => { history.pushState({}, "", "/app/state"); const p = location.pathname;
                      history.back(); return p; },
  parse_link: () => { const a = document.createElement("a"); a.href = "/parse"; return a.pathname; },
};
(async () => {
  out.address = location.pathname + location.search;
  for (const [name, check] of Object.entries(checks))
    try { out[name] = await check(); } catch (e) { out[name] = "ERROR " + e; }
  for (const kind of KINDS) {
    const f = document.createElement("iframe"); f.src = "/nav/" + kind; document.body.append(f);
  }
  await fetch(location.origin + MOUNT + "/__report", {method: "POST", body: JSON.stringify(out)});
})();
</script></body></html>"""

NAVIGATION = r"""<html><body><script>
const kind = "KIND", to = "/landed/" + kind;
const add = (html) => { document.body.insertAdjacentHTML("beforeend", html); return document.body.lastElementChild; };
// Navigations during load replace the page, so start once it has loaded.
onload = () => setTimeout(() => ({
  location: () => { location.href = to; },
  replace: () => location.replace(to),
  link: () => add(`<a href="${to}"><b>x</b></a>`).firstChild.click(),
  absolute_link: () => add(`<a href="https://login.example.com${to}">x</a>`).click(),
  submit_event: () => add(`<form method="post" action="${to}"><input name="action" value="v"></form>`).requestSubmit(),
  submit_call: () => add(`<form method="post" action="${to}"><input name="a" value="v"></form>`).submit(),
  formaction: () => add(`<form method="post" action="/wrong"><button formaction="${to}">x</button></form>`).firstChild.click(),
  open: () => window.open(to, "_self"),
  handler_action: () => {
    const f = add(`<form method="post" action="/wrong"><input name="a" value="v"></form>`);
    f.onsubmit = () => { f.action = to; }; f.requestSubmit();
  },
  handler_href: () => { const a = add(`<a href="/wrong">x</a>`); a.onclick = () => { a.href = to; }; a.click(); },
  detached: () => { const a = document.createElement("a"); a.href = to; a.click(); },
  detached_event: () => { const a = document.createElement("a"); a.href = to; a.dispatchEvent(new MouseEvent("click")); },
  download: () => { const a = document.createElement("a"); a.href = to; a.download = "x"; a.click(); },
  rewritten: () => {
    document.open(); document.write(`<form method="post" action="${to}"><input name="a" value="v"></form>`);
    document.close(); document.forms[0].requestSubmit();
  },
  custom_form: () => {
    class F extends HTMLFormElement {} customElements.define("x-f", F, {extends: "form"});
    const f = new F(); f.method = "post"; f.innerHTML = '<input name="action" value="v">';
    f.setAttribute("action", to); document.body.append(f); f.submit();
  },
})[kind](), 50);
</script></body></html>"""

KINDS = [
    "link",
    "absolute_link",
    "submit_event",
    "submit_call",
    "formaction",
    "open",
    "handler_action",
    "handler_href",
    "detached",
    "detached_event",
    "download",
    "rewritten",
    "custom_form",
]
NAVIGATION_API_KINDS = ["location", "replace"]


class NoNavigationApi(BaseInterceptor):
    """Make the browser look like an older one. Must come after ScriptRoutingInterceptor."""

    async def on_page_html(self, ctx):
        script = "<script>Object.defineProperty(window, 'navigation', {value: undefined})</script>"
        ctx.text = ctx.text.replace("<script>", script + "<script>", 1)


async def run_browser(mount, interceptors, kinds):
    """Load the page through the proxy; return its report, the site's log and the misses."""
    prefix = mount.rstrip("/")
    log, missed, report = [], [], {}
    landings = {f"/landed/{kind}" for kind in kinds}

    def site(request):
        path = request.url.path
        assert request.url.host == "login.example.com"
        log.append((request.method, request.url.raw_path.decode(), request.content.decode()))
        if path == "/go":
            return httpx.Response(302, headers={"Location": "/app/page?name=A%20B&u=%2Fa"})
        if path == "/app/page":
            return httpx.Response(
                200,
                text=PAGE.replace("MOUNT", json.dumps(prefix)).replace("KINDS", json.dumps(kinds)),
                headers=HTML,
            )
        if path.startswith("/nav/"):
            return httpx.Response(
                200, text=NAVIGATION.replace("KIND", path.rsplit("/", 1)[1]), headers=HTML
            )
        if path == "/landed/download":
            return httpx.Response(204)  # the request is what matters; give Chrome no file to save
        types = {
            ".js": ("application/javascript", "self.postMessage && postMessage('worked', '*')"),
            ".css": ("text/css", ""),
            ".svg": ("image/svg+xml", '<svg xmlns="http://www.w3.org/2000/svg"/>'),
        }
        if path == "/js/worker.js":
            return httpx.Response(
                200, text="postMessage('worked')", headers={"Content-Type": "text/javascript"}
            )
        content_type, body = types.get(Path(path).suffix, ("text/plain", "site"))
        return httpx.Response(200, text=body, headers={"Content-Type": content_type})

    async def handler(request):
        if request.rel_url.raw_path == f"{prefix}/__report":
            report.update(json.loads(await request.text()))
            return web.Response()
        if not request.rel_url.raw_path.startswith(mount):
            missed.append(request.path)
            raise web.HTTPNotFound()
        return await proxy.all_handler(request)

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    url = URL(f"http://127.0.0.1:{runner.addresses[0][1]}{mount}")
    session = httpx.AsyncClient(transport=httpx.MockTransport(site))
    proxy = AuthCaptureProxy(url, URL(SITE + "/go"), session)
    proxy.tests = {"never": lambda *_: None}
    proxy.interceptors = interceptors
    profile = tempfile.mkdtemp()
    # In case Chrome saves anything, keep it out of the user's own folder and don't ask
    downloads = Path(profile, "downloads")
    settings = {"download": {"default_directory": str(downloads), "prompt_for_download": False}}
    Path(profile, "Default").mkdir()
    Path(profile, "Default", "Preferences").write_text(json.dumps(settings))
    browser = await asyncio.create_subprocess_exec(
        BROWSER,
        "--headless=new",
        "--no-sandbox",
        "--no-first-run",
        f"--user-data-dir={profile}",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",  # no internet access
        str(url),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        for _ in range(600):
            landed = {path for _, path, _ in log} | set(missed)
            if report and landed >= landings:
                break
            await asyncio.sleep(0.1)
    finally:
        browser.terminate()
        try:
            await asyncio.wait_for(browser.wait(), 10)
        except asyncio.TimeoutError:
            browser.kill()
            await browser.wait()
        await runner.cleanup()
        await session.aclose()
        shutil.rmtree(profile, ignore_errors=True)
    return report, log, [path for path in missed if path != "/favicon.ico"]


@pytest.mark.skipif(not BROWSER, reason="needs Chrome or Chromium; set CHROME_PATH")
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mount", "navigation_api"), [("/", True), ("/auth/my%20proxy", True), ("/auth/proxy", False)]
)
async def test_script_requests_stay_in_the_proxy(mount, navigation_api):
    """Every kind of request a script makes reaches the site at the address it meant."""
    prefix = mount.rstrip("/")
    interceptors, kinds = [ScriptRoutingInterceptor()], KINDS + NAVIGATION_API_KINDS
    if not navigation_api:
        interceptors, kinds = interceptors + [NoNavigationApi()], KINDS
    report, log, missed = await run_browser(mount, interceptors, kinds)
    assert missed == []
    assert report == {
        "address": f"{prefix}/app/page?name=A%20B&u=%2Fa",
        "fetch_root": "site",
        "fetch_relative": "site",
        "fetch_absolute": "site",
        "fetch_url_object": "site",
        "fetch_request_with_body": "site",
        "fetch_already_proxied": "site",
        "xhr_root": "site",
        "beacon": "true",
        "script_property": "loaded",
        "script_attribute": "loaded",
        "stylesheet": "loaded",
        "image": "loaded",
        "worker": "worked",
        "request_type": "true",
        "other_host": "https://cdn.example.net/x",
        "data_url": "hi",
        "trusted_script": "loaded",
        "empty_frame": "",
        "native": "fetch,1,true",
        "stop": report["stop"],
        "search": "?name=A%20B&u=%2Fa",
        "push_state": f"{prefix}/app/state",
        "parse_link": "/parse",
    }
    assert URL(report["stop"]).path == "/stop"
    for expected in (
        ("GET", "/api/root?q=1", ""),
        ("GET", "/app/relative", ""),
        ("GET", "/api/absolute", ""),
        ("GET", "/api/url", ""),
        ("POST", "/api/request", "R"),
        ("GET", "/api/proxied", ""),
        ("POST", "/api/xhr", "X"),
        ("POST", "/api/beacon", "B"),
        ("POST", "/landed/submit_event", "action=v"),
        ("POST", "/landed/submit_call", "a=v"),
        ("POST", "/landed/formaction", ""),
        ("POST", "/landed/handler_action", "a=v"),
        ("POST", "/landed/rewritten", "a=v"),
        ("POST", "/landed/custom_form", "action=v"),
    ):
        assert expected in log
    assert {path for _, path, _ in log} >= {f"/landed/{kind}" for kind in kinds}


async def serve_page(html, path="/login", host=SITE + "/login"):
    """Return the html the proxy sends for a page, without needing a browser."""

    def site(_):
        return httpx.Response(200, text=html, headers=HTML)

    async with httpx.AsyncClient(transport=httpx.MockTransport(site)) as session:
        proxy = AuthCaptureProxy(URL("http://127.0.0.1/p"), URL(host), session)
        proxy.interceptors = [ScriptRoutingInterceptor()]
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", proxy.all_handler)
        async with TestClient(TestServer(app)) as client:
            proxy._proxy_url = client.make_url("/p")
            page = await (await client.get(URL("/p" + path, encoded=True), headers=NAVIGATE)).text()
            fragment = await (
                await client.get("/p" + path, headers={"Sec-Fetch-Mode": "cors"})
            ).text()
    return page, fragment


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "before",
    [
        "<!DOCTYPE html><html lang='en'><head class='x'>",
        "<!DOCTYPE html><html><header>title</header>",
        "<!DOCTYPE html>",
        "",
        "<!-- build 1 -->\n<!DOCTYPE html><html><title>t</title>",
        "\ufeff<!DOCTYPE html><html>",
        "<?xml version='1.0'?><!DOCTYPE html><html>",
        "<!DOCTYPE html><!-- the <head> goes here --><html><head>",
        "<!DOCTYPE html><html><body>text",
    ],
)
async def test_script_runs_first_and_only_on_pages(before):
    """It precedes the page's scripts, keeps the doctype first, and skips AJAX fragments."""
    page, fragment = await serve_page(before + "<script>first()</script>")
    assert page.count("history.replaceState") == 1
    assert page.index("history.replaceState") < page.index("first()")
    doctype = page.find("<!DOCTYPE html>")
    assert ("<!DOCTYPE html>" in before) == (doctype >= 0)
    assert doctype < page.index("history.replaceState")
    assert page.find("<!--") < 0 or page.count("-->", 0, page.index("<script>")) == 1
    assert "history.replaceState" not in fragment


@pytest.mark.asyncio
async def test_markup_inside_a_script_is_not_the_head():
    """A page's own string that contains <head> must stay intact."""
    own = "<script>var mark = '<head></head>';</script>"
    page, _ = await serve_page("<!DOCTYPE html><html>" + own)
    assert own in page
    assert page.index("history.replaceState") < page.index(own)


@pytest.mark.asyncio
async def test_page_address_cannot_break_out_of_the_script():
    """A hostile address stays inside its JavaScript string."""
    page, _ = await serve_page("<p>x</p>", path='/a?q=</script><script>alert(1)</script>"')
    assert "<script>alert(1)" not in page
    assert page.count("<script") == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("https://login.example.com/login", '"login.example.com"'),
        ("https://login.example.com:8443/login", '"login.example.com:8443"'),
        ("http://[::1]:81/login", '"[::1]:81"'),
        ("https://bücher.example/login", '"xn--bcher-kva.example"'),
    ],
)
async def test_site_host_matches_what_the_browser_reports(host, expected):
    """Ports, IPv6 and international names use the form JavaScript's URL.host gives."""
    page, _ = await serve_page("<p>x</p>", host=host)
    assert f', {expected}, "/p/login", false);' in page


@pytest.mark.asyncio
async def test_page_from_a_host_the_proxy_did_not_follow_is_left_alone():
    """Its requests belong to another host, so routing them here would misdirect them."""

    def site(request):
        if request.url.host == "login.example.com":
            return httpx.Response(302, headers={"Location": "https://other.example.com/page"})
        return httpx.Response(200, text="<p>other</p>", headers=HTML)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(site), follow_redirects=True
    ) as session:
        proxy = AuthCaptureProxy(URL("http://127.0.0.1/p"), URL(SITE + "/login"), session)
        proxy.redirect_filters = {"url": [".*other.example.com.*"]}
        proxy.interceptors = [ScriptRoutingInterceptor()]
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", proxy.all_handler)
        async with TestClient(TestServer(app)) as client:
            proxy._proxy_url = client.make_url("/p")
            page = await (await client.get("/p/login", headers=NAVIGATE)).text()
    assert proxy.host_url.host == "login.example.com"
    assert "<p>other</p>" in page
    assert "history.replaceState" not in page
