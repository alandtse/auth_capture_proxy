"""End-to-end forwarding tests: real aiohttp requests through the proxy to a mocked site."""

import asyncio
import logging
import time
from contextlib import asynccontextmanager

import httpx
import pytest
from aiohttp import FormData, web
from aiohttp.test_utils import TestClient, TestServer
from bs4 import BeautifulSoup
from multidict import MultiDict
from yarl import URL

from authcaptureproxy import AuthCaptureProxy
from authcaptureproxy.auth_capture_proxy import _parse_multipart_fields
from authcaptureproxy.examples.modifiers import autofill, edit_form_tags
from authcaptureproxy.helper import (
    convert_multidict_to_dict,
    redact_headers,
    redact_names,
    redact_url,
)
from authcaptureproxy.interceptor import BaseInterceptor

SECRET = "S3CRET"  # nosec B105 - synthetic test value
ORIGIN = "https://login.example.com"
MOUNT = "/auth/proxy"
NAVIGATE = {"Sec-Fetch-Mode": "navigate"}
AJAX = {"Sec-Fetch-Mode": "cors"}
HTML = {"Content-Type": "text/html; charset=utf-8"}


@asynccontextmanager
async def proxied(upstream, host=ORIGIN + "/start", mount=MOUNT, **kwargs):
    """Yield a (proxy, browser) pair whose upstream requests are answered by ``upstream``."""
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as session:
        proxy = AuthCaptureProxy(URL(f"http://127.0.0.1{mount}"), URL(host), session, **kwargs)
        proxy.tests = {"never": lambda *_: None}
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", proxy.all_handler)
        async with TestClient(TestServer(app)) as browser:
            proxy._proxy_url = browser.make_url(mount)
            yield proxy, browser


# --- status codes ---------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [201, 204, 401, 403, 404, 429, 500, 503])
@pytest.mark.parametrize("fetch_mode", [NAVIGATE, AJAX])
@pytest.mark.parametrize("content_type", ["text/html", "application/json"])
async def test_upstream_status_is_preserved(status, fetch_mode, content_type):
    """The browser sees the site's status, for pages, AJAX and passed-through content."""
    body = "" if status == 204 else "<p>body</p>"

    def upstream(_):
        return httpx.Response(status, text=body, headers={"Content-Type": content_type})

    async with proxied(upstream) as (_, browser):
        response = await browser.get(f"{MOUNT}/x", headers=fetch_mode)
        assert response.status == status
        assert await response.text() == body


@pytest.mark.asyncio
async def test_success_page_is_ok_when_final_page_is_an_error():
    """A page returned by a test is the proxy's own, so the site's status doesn't apply.

    Login flows commonly end on a landing URL that does not exist.
    """
    async with proxied(lambda _: httpx.Response(404, text="gone", headers=HTML)) as (
        proxy,
        browser,
    ):
        proxy.tests = {"done": lambda *_: "Logged in"}
        response = await browser.get(f"{MOUNT}/landing", headers=NAVIGATE)
        assert (response.status, await response.text()) == (200, "Logged in")


# --- request bodies -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_multipart_upload_is_forwarded_unchanged():
    """File uploads reach the site byte for byte, and plain fields are captured."""
    seen = []
    binary = bytes(range(256)) + b"\r\n--not-a-boundary\r\n"

    def upstream(request):
        seen.append(request)
        return httpx.Response(200, text="ok")

    form = FormData()
    form.add_field("user", "zoë")
    form.add_field("tag", "a")
    form.add_field("tag", "b")
    form.add_field("upload", binary, filename="a.bin", content_type="application/octet-stream")
    async with proxied(upstream) as (proxy, browser):
        response = await browser.post(f"{MOUNT}/upload", data=form, headers=AJAX)
        assert response.status == 200
        assert proxy.data == {"user": "zoë", "tag": ["a", "b"]}
    sent = seen[0]
    boundary = sent.headers["content-type"].split("boundary=")[1].strip('"')
    assert sent.content.startswith(f"--{boundary}\r\n".encode())
    assert binary in sent.content
    assert b'filename="a.bin"' in sent.content


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize(
    "body", ['{"a": 1}', "{}", "[1, 2]", "[]", "null", "0", "false", "{not json", '{"n": 1.0}']
)
async def test_json_body_is_forwarded(method, body):
    """Any JSON body is forwarded as sent, whatever its type and HTTP method."""
    seen = []

    def upstream(request):
        seen.append((request.method, request.headers["content-type"], request.content.decode()))
        return httpx.Response(200, json={})

    async with proxied(upstream) as (proxy, browser):
        headers = {**AJAX, "Content-Type": "application/json"}
        response = await browser.request(method, f"{MOUNT}/api", data=body, headers=headers)
        assert response.status == 200
        assert proxy.data == (
            {"a": 1} if body == '{"a": 1}' else {"n": 1.0} if "1.0" in body else {}
        )
    assert seen == [(method, "application/json", body)]


@pytest.mark.asyncio
@pytest.mark.parametrize("content_type", ["application/json", "multipart/form-data; boundary=x"])
async def test_body_keeps_its_type_when_headers_are_dropped(content_type):
    """Subclasses may return no headers (teslajsonpy does for its MFA step)."""
    seen = []

    def upstream(request):
        seen.append(request.headers["content-type"])
        return httpx.Response(200)

    async def no_headers(*_):
        return {}

    async with proxied(upstream) as (proxy, browser):
        proxy.modify_headers = no_headers
        headers = {**AJAX, "Content-Type": content_type}
        await browser.post(f"{MOUNT}/api", data=b"{}", headers=headers)
    assert seen == [content_type]


@pytest.mark.asyncio
async def test_other_json_types_keep_their_body():
    """Types that merely contain "json" are forwarded rather than dropped."""
    seen = []

    def upstream(request):
        seen.append(request.content)
        return httpx.Response(200)

    async with proxied(upstream) as (_, browser):
        headers = {**AJAX, "Content-Type": "application/x-ndjson"}
        await browser.post(f"{MOUNT}/api", data='{"a":1}\n{"a":2}\n', headers=headers)
    assert seen == [b'{"a":1}\n{"a":2}\n']


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "DELETE"])
async def test_repeated_form_fields_are_all_sent(method):
    """Every value of a repeated form field is sent, including empty ones."""
    seen = []

    def upstream(request):
        seen.append(request.content.decode())
        return httpx.Response(200)

    async with proxied(upstream) as (_, browser):
        await browser.request(
            method, f"{MOUNT}/f", data=[("a", ""), ("a", "2"), ("a", "3"), ("b", "x")], headers=AJAX
        )
    assert seen == ["a=&a=2&a=3&b=x"]


def test_convert_multidict_keeps_every_value():
    """Three or more values are all kept in order; flat keeps only the last."""
    multi = MultiDict([("a", ""), ("a", "2"), ("a", "3"), ("b", "")])
    assert convert_multidict_to_dict(multi) == {"a": ["", "2", "3"], "b": ""}
    assert convert_multidict_to_dict(multi, flat=True) == {"a": "3", "b": ""}


@pytest.mark.asyncio
async def test_form_body_on_an_unusual_method_is_forwarded():
    """aiohttp doesn't parse forms for every method, so the body is passed on as it is."""
    seen = []

    def upstream(request):
        seen.append((request.method, request.content))
        return httpx.Response(200)

    async with proxied(upstream) as (_, browser):
        await browser.request("OPTIONS", f"{MOUNT}/f", data={"a": "1"}, headers=AJAX)
    assert seen == [("OPTIONS", b"a=1")]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("application/json", b'{"a": 1}'),
        ("multipart/form-data; boundary=x", b"--x--"),
        ("multipart/form-data", b"no boundary"),
        ("application/json; charset=bogus", b"{}"),
        ("text/plain", b"text"),
    ],
)
async def test_body_read_by_an_interceptor_or_malformed_is_forwarded(content_type, body):
    """The body arrives even if an interceptor read it first or it can't be parsed."""
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(200)

    class Reader(BaseInterceptor):
        async def on_request(self, ctx):
            await ctx.request.read()

    async with proxied(upstream) as (proxy, browser):
        proxy.interceptors = [Reader()]

        async def chunks():
            yield body

        headers = {**AJAX, "Content-Type": content_type}
        response = await browser.post(f"{MOUNT}/f", data=chunks(), headers=headers)
        assert response.status == 200
    assert seen[0].content == body
    # The browser's chunked encoding must not be combined with the new length.
    assert "transfer-encoding" not in seen[0].headers
    assert seen[0].headers["content-length"] == str(len(body))


def test_multipart_fields():
    """Names may be international; files are skipped; large bodies are fast."""
    disposition = 'Content-Disposition: form-data; name="'
    body = (
        f'--b\r\n{disposition}naïve"\r\n\r\nzoë\r\n\r\n'
        f'--b\r\n{disposition}f"; filename="f"\r\n\r\n' + "\r\n" * 2_000_000 + "\r\n--b--\r\n"
    ).encode()
    start = time.perf_counter()
    fields = _parse_multipart_fields('multipart/form-data; boundary="b"', body)
    assert fields == {"naïve": "zoë\r\n"}
    assert time.perf_counter() - start < 1


@pytest.mark.asyncio
async def test_only_decodable_encodings_are_accepted():
    """The site must not use an encoding that httpx can't decode."""
    seen = []

    def upstream(request):
        seen.append(request.headers["accept-encoding"])
        return httpx.Response(200)

    async with proxied(upstream) as (proxy, browser):
        proxy.session.headers["Accept-Encoding"] = "gzip, deflate"
        for value in ("gzip, deflate, br, zstd", "br"):
            await browser.get(f"{MOUNT}/x", headers={**AJAX, "Accept-Encoding": value})
    assert seen == ["gzip, deflate", "identity"]


# --- form actions ---------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("mount", ["/", "/auth/proxy"])
@pytest.mark.parametrize("form", ['<form action="">', "<form>", "<form action=' '>"])
async def test_form_without_address_submits_to_its_own_page(form, mount):
    """A form with no action posts back to the page it is on, on every page visited.

    The pages are reached through a redirect, so the browser's address is not the page's.
    """

    def upstream(request):
        if request.url.path.startswith("/go/"):
            step = request.url.path.rsplit("/", 1)[1]
            return httpx.Response(302, headers={"Location": f"/login/{step}?a=1&b=%2F"})
        return httpx.Response(200, text=f"<html><body>{form}</form></body></html>", headers=HTML)

    prefix = mount.rstrip("/")
    async with proxied(upstream, mount=mount) as (_, browser):
        for step in ("one", "two", "three"):
            response = await browser.get(f"{prefix}/go/{step}", headers=NAVIGATE)
            form_tag = BeautifulSoup(await response.text(), "html.parser").form
            action = response.url.join(URL(form_tag["action"]))
            assert URL(action).origin() == browser.make_url("/").origin()
            assert URL(action).path_qs == URL(f"{prefix}/login/{step}?a=1&b=/").path_qs


@pytest.mark.asyncio
async def test_pages_loading_together_keep_their_own_form_address():
    """A slow page must not pick up the address of a page that loads meanwhile."""

    async def upstream(request):
        return httpx.Response(200, text="<form></form>", headers=HTML)

    async with proxied(upstream) as (proxy, browser):

        async def slow(html):
            await asyncio.sleep(0.05)
            return html

        proxy.modifiers = {"slow": slow}

        async def action(page):
            response = await browser.get(f"{MOUNT}/{page}", headers=NAVIGATE)
            return URL(BeautifulSoup(await response.text(), "html.parser").form["action"]).path

        pages = [f"p{number}" for number in range(8)]
        assert await asyncio.gather(*map(action, pages)) == [f"{MOUNT}/{p}" for p in pages]


@pytest.mark.asyncio
@pytest.mark.parametrize("form", ['<form action="">', "<form>"])
async def test_form_on_a_page_from_another_host_keeps_the_browser_address(form):
    """The same path within the proxy would belong to the main host."""

    class OtherHost(BaseInterceptor):
        async def on_request(self, ctx):
            ctx.site = "https://other.example.net/page?x=1"

    async with proxied(lambda _: httpx.Response(200, text=form, headers=HTML)) as (proxy, browser):
        proxy.interceptors = [OtherHost()]
        response = await browser.get(f"{MOUNT}/__other__/page?x=1", headers=NAVIGATE)
        action = BeautifulSoup(await response.text(), "html.parser").form["action"]
        assert action == f"{MOUNT}/__other__/page?x=1"


@pytest.mark.asyncio
async def test_form_works_when_the_browser_uses_another_hostname():
    """A form without an address stays on the hostname the browser is using."""
    page = "<form></form>"
    async with proxied(lambda _: httpx.Response(200, text=page, headers=HTML)) as (proxy, browser):
        proxy._proxy_url = proxy._proxy_url.with_host("ha.local")
        response = await browser.get(f"{MOUNT}/p", headers=NAVIGATE)
        assert f'action="{MOUNT}/p"' in await response.text()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "before",
    [
        "<!-- <script> -->",
        '<div title="<script>"></div>',
        "<script>1</script>\n<p>\n",
        '<script type = "text/html"><form action="x"></form></script>',
    ],
)
async def test_relative_form_after_script_like_text(before):
    """Text that looks like a script doesn't stop later forms being resolved."""
    page = before + '<form id="f" action="next"></form>'
    async with proxied(lambda _: httpx.Response(200, text=page, headers=HTML)) as (_, browser):
        response = await browser.get(f"{MOUNT}/dir/page", headers=NAVIGATE)
        form = BeautifulSoup(await response.text(), "html.parser").find("form", id="f")
        assert URL(form["action"]).path == f"{MOUNT}/dir/next"


@pytest.mark.parametrize("text", ["<script ", "<form ", "<form action='", "<!--<form>"])
def test_hostile_markup_is_handled_quickly(text):
    """Repeated unfinished tags must not take quadratic time."""
    html = text * 40000
    start = time.perf_counter()
    edit_form_tags(html, lambda tag: tag)
    assert time.perf_counter() - start < 2


@pytest.mark.asyncio
async def test_user_html_modifiers():
    """They run before the built-in ones, can replace or disable them, and can be added late."""
    page = '<a href="/rel"></a>'
    seen = []

    def mine(html):
        seen.append(html)
        return html

    async with proxied(lambda _: httpx.Response(200, text=page, headers=HTML)) as (proxy, browser):

        async def get():
            return await (await browser.get(f"{MOUNT}/p", headers=NAVIGATE)).text()

        modifiers = {"mine": mine}
        proxy.modifiers = {"text/html": modifiers}
        assert f'{MOUNT}/rel"' in await get()
        assert seen == [page]
        modifiers["late"] = mine
        modifiers["prepend_relative_urls"] = lambda html: html
        assert await get() == page.replace("></a>", "></a>")
        assert len(seen) == 3
        proxy.modifiers = {"text/html": {}}
        assert await get() == page


@pytest.mark.asyncio
async def test_forms_inside_scripts_are_left_alone():
    """Setting an action must not touch markup inside JavaScript strings."""
    script = """<script>var s = "<form>", t = `<form action="${to}"> <form action="">`;</script>"""
    page = f"<html><body>{script}</body></html>"
    async with proxied(lambda _: httpx.Response(200, text=page, headers=HTML)) as (_, browser):
        response = await browser.get(f"{MOUNT}/x", headers=NAVIGATE)
        assert script in await response.text()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("form", "expected"), [("", ""), (' action=""', ""), (' action="next"', "next")]
)
async def test_forms_inside_html_templates_get_an_address(form, expected):
    """Templates held in <script type="text/html"> are html, unlike other scripts."""
    page = f'<script type="text/html"><form{form}></form></script><form action="after"></form>'
    async with proxied(lambda _: httpx.Response(200, text=page, headers=HTML)) as (_, browser):
        response = await browser.get(f"{MOUNT}/login/page", headers=NAVIGATE)
        soup = BeautifulSoup(await response.text(), "html.parser")
        template = BeautifulSoup(soup.script.string, "html.parser")
        assert URL(template.form["action"]).path == f"{MOUNT}/login/{expected or 'page'}"
        assert URL(soup.form["action"]).path == f"{MOUNT}/login/after"


@pytest.mark.asyncio
async def test_links_follow_a_change_of_host():
    """After a redirect to another host, that host's absolute links go through the proxy."""

    def upstream(request):
        if request.url.path == "/move":
            return httpx.Response(302, headers={"Location": "https://other.example.com/page"})
        link = f"https://{request.url.host}/next"
        return httpx.Response(200, text=f'<a href="{link}">n</a>', headers=HTML)

    async with proxied(upstream) as (_, browser):
        for path in ("/page", "/move"):
            response = await browser.get(MOUNT + path, headers=NAVIGATE)
            href = BeautifulSoup(await response.text(), "html.parser").a["href"]
            assert href == str(browser.make_url(f"{MOUNT}/next"))


# --- response headers -----------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("fetch_mode", [NAVIGATE, AJAX])
@pytest.mark.parametrize("content_type", ["text/html", "application/json"])
@pytest.mark.parametrize("preserve_headers", [True, False])
async def test_site_headers_cannot_affect_the_proxy_origin(
    fetch_mode, content_type, preserve_headers
):
    """Cookies and origin-wide policies belong to the site, not to the proxy's own origin."""
    private = {
        "Set-Cookie": "session=SECRET; Path=/",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Clear-Site-Data": '"*"',
        "Alt-Svc": 'h3=":443"',
    }

    def upstream(_):
        headers = {**private, "Content-Type": content_type, "X-Captcha": "yes"}
        return httpx.Response(200, text="{}", headers=headers)

    async with proxied(upstream, preserve_headers=preserve_headers) as (proxy, browser):
        response = await browser.get(f"{MOUNT}/x", headers=fetch_mode)
        assert not [name for name in private if name in response.headers]
        if fetch_mode is AJAX or preserve_headers:
            assert response.headers["X-Captcha"] == "yes"
        # The proxy itself still keeps the site's cookies.
        assert proxy.session.cookies["session"] == "SECRET"


# --- logging --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_debug_logs_do_not_contain_secrets(caplog):
    """Debug logs name what was sent without including the values."""
    page = '<form action="/next?csrf=S3CRET"><input name="password"></form>'

    def upstream(request):
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": f"{ORIGIN}/end?code=S3CRET"})
        headers = {**HTML, "Set-Cookie": "sid=S3CRET", "Location": "/?t=S3CRET"}
        headers["amz-aamation-resp"] = "S3CRET"
        return httpx.Response(200, text=page, headers=headers)

    async with proxied(upstream) as (proxy, browser):
        proxy.modifiers = {"autofill": lambda html: autofill({"password": SECRET}, html)}
        caplog.set_level(logging.DEBUG, logger="authcaptureproxy")
        headers = {
            **NAVIGATE,
            "Cookie": "ha=S3CRET",
            "Authorization": "Bearer S3CRET",
            "X-Original-URL": "/?code=S3CRET",
            "Referer": str(browser.make_url(f"{MOUNT}/?code=S3CRET")),
        }
        url = f"{MOUNT}/signin?token=S3CRET"
        await browser.post(url, data={"password": SECRET}, headers=headers)
        await browser.post(url, json={"password": SECRET}, headers=headers)
        mislabelled = {**headers, "Content-Type": "application/x-www-form-urlencoded"}
        await browser.post(url, data='{"password": "S3CRET"}', headers=mislabelled)
        proxy._host_url = URL("https://elsewhere.example.com")
        proxy.redirect_filters = {"url": ["login"]}
        await browser.get(f"{MOUNT}/redirect", headers=headers)
        proxy.tests = {"done": lambda *_: URL("/callback?code=S3CRET")}
        await browser.get(url, headers=headers, allow_redirects=False)
        proxy.tests = {"done": lambda *_: "welcome S3CRET"}
        await browser.get(url, headers=headers)
    records = [r for r in caplog.records if r.name.startswith("authcaptureproxy")]
    messages = [record.getMessage() for record in records]
    assert [m for m in messages if SECRET in m] == []
    assert any("password" in m for m in messages)
    assert any("token=" in m for m in messages)


def test_redaction_helpers():
    """Names and structure stay readable; values are hidden."""
    assert redact_names({"user": 1, "a[b].c-d": 1, '{"p":1}': 1}) == ["user", "a[b].c-d", "***"]
    assert (
        redact_url("https://u:p@h.com/a?x=1&y=2&z#f=3") == "https://***@h.com/a?x=***&y=***&***#***"
    )
    assert redact_url("/plain/path") == "/plain/path"
    assert redact_headers({"Cookie": "a", "Accept": "b", "Referer": "/?q=1", "X-Api-Key": "k"}) == {
        "Cookie": "***",
        "Accept": "b",
        "Referer": "/?q=***",
        "X-Api-Key": "***",
    }
