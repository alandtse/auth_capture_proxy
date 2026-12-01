"""Tests for the Amazon WAF interceptor."""

import base64
import json
from unittest.mock import MagicMock, patch
from urllib.parse import urljoin

import httpx
import pytest
from aiohttp import web
from yarl import URL

from authcaptureproxy.examples.amazon_waf import AmazonWAFInterceptor, _ap_challenge_shim
from authcaptureproxy.interceptor import InterceptContext
from tests.shim_js import run_shim

HOST_URL = URL("https://www.amazon.it")
PROXY_URL = URL("https://192.168.1.100:8123/auth/proxy")


def _make_ctx(**kwargs):
    """Create an InterceptContext with Amazon-like defaults."""
    proxy = MagicMock()
    proxy._host_url = HOST_URL
    proxy._build_response = MagicMock(side_effect=lambda **kw: _async_response(kw.get("text", "")))
    defaults = dict(
        request=MagicMock(),
        proxy=proxy,
        access_url=PROXY_URL,
        host_url=HOST_URL,
        method="get",
    )
    defaults.update(kwargs)
    return InterceptContext(**defaults)


async def _async_response(text):
    """Helper to create a web.Response from async mock."""
    return web.Response(text=text)


# --- on_request tests ---


@pytest.mark.asyncio
async def test_on_request_amzn_host_routing():
    """__amzn_host__ marker routes to correct host."""
    interceptor = AmazonWAFInterceptor()
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/__amzn_host__fls-eu.amazon.it/1/batch/1")
    req.query_string = ""
    ctx = _make_ctx(request=req)

    await interceptor.on_request(ctx)
    assert ctx.site == "https://fls-eu.amazon.it/1/batch/1"
    assert ctx.short_circuit is None


@pytest.mark.asyncio
async def test_on_request_amzn_host_with_query():
    """__amzn_host__ routing preserves query string."""
    interceptor = AmazonWAFInterceptor()
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/__amzn_host__fls-eu.amazon.it/path")
    req.query_string = "key=value&other=1"
    ctx = _make_ctx(request=req)

    await interceptor.on_request(ctx)
    assert ctx.site == "https://fls-eu.amazon.it/path?key=value&other=1"


@pytest.mark.asyncio
async def test_on_request_blocked_host():
    """Non-Amazon host returns short_circuit error."""
    interceptor = AmazonWAFInterceptor()
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/__amzn_host__evil.example.com/steal")
    req.query_string = ""
    ctx = _make_ctx(request=req)

    await interceptor.on_request(ctx)
    assert ctx.short_circuit is not None


@pytest.mark.asyncio
async def test_on_request_awswaf_allowed():
    """awswaf.com hosts are allowed through."""
    interceptor = AmazonWAFInterceptor()
    req = MagicMock()
    req.url = URL(
        "https://192.168.1.100:8123/auth/proxy/__amzn_host__abc123.token.awswaf.com/verify"
    )
    req.query_string = ""
    ctx = _make_ctx(request=req)

    await interceptor.on_request(ctx)
    assert ctx.site == "https://abc123.token.awswaf.com/verify"
    assert ctx.short_circuit is None


@pytest.mark.asyncio
async def test_on_request_no_marker():
    """Normal request without marker: ctx.site stays empty."""
    interceptor = AmazonWAFInterceptor()
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/ap/signin")
    req.query_string = ""
    ctx = _make_ctx(request=req)

    await interceptor.on_request(ctx)
    assert ctx.site == ""
    assert ctx.short_circuit is None


# --- on_request_data tests ---


@pytest.mark.asyncio
async def test_on_request_data_valid_aamation():
    """Valid base64 aamation token is forwarded as-is."""
    interceptor = AmazonWAFInterceptor()
    # Create a valid base64-encoded JSON token
    token_data = json.dumps({"sessionToken": "abc123"}).encode()
    valid_token = base64.urlsafe_b64encode(token_data).decode().rstrip("=")

    proxy = MagicMock()
    proxy._login = MagicMock()
    ctx = _make_ctx(
        proxy=proxy,
        site="/ap/cvf/verify",
        data={
            "cvf_aamation_response_token": valid_token,
            "cvf_aamation_error_code": "",
            "cvf_captcha_captcha_action": "verifyAamationChallenge",
        },
    )

    await interceptor.on_request_data(ctx)
    # Token should not be cleared
    assert ctx.data["cvf_aamation_response_token"] == valid_token


@pytest.mark.asyncio
async def test_on_request_data_invalid_aamation_with_totp():
    """Invalid aamation token is cleared and TOTP injected."""
    interceptor = AmazonWAFInterceptor()
    proxy = MagicMock()
    proxy._login = MagicMock()
    proxy._login.get_totp_token = MagicMock(return_value="123456")
    ctx = _make_ctx(
        proxy=proxy,
        site="/ap/cvf/verify",
        data={
            "cvf_aamation_response_token": "invalid_not_base64",  # nosec B105: Test fixture.
            "cvf_aamation_error_code": "NetworkError",
            "cvf_captcha_captcha_action": "",
        },
    )

    await interceptor.on_request_data(ctx)
    assert ctx.data["cvf_aamation_response_token"] == ""
    assert ctx.data["cvf_aamation_error_code"] == ""
    assert ctx.data["otpCode"] == "123456"
    assert ctx.data["rememberDevice"] == "true"


@pytest.mark.asyncio
async def test_on_request_data_invalid_aamation_no_totp():
    """Invalid aamation without TOTP: fields cleared, no OTP."""
    interceptor = AmazonWAFInterceptor()
    proxy = MagicMock()
    proxy._login = MagicMock(spec=[])  # No get_totp_token
    ctx = _make_ctx(
        proxy=proxy,
        site="/ap/cvf/verify",
        data={
            "cvf_aamation_response_token": "bad",  # nosec B105: Test fixture.
            "cvf_aamation_error_code": "err",
            "cvf_captcha_captcha_action": "x",
        },
    )

    await interceptor.on_request_data(ctx)
    assert ctx.data["cvf_aamation_response_token"] == ""
    assert "otpCode" not in ctx.data


@pytest.mark.asyncio
async def test_on_request_data_non_cvf():
    """Non-CVF POST: no modification to data."""
    interceptor = AmazonWAFInterceptor()
    proxy = MagicMock()
    proxy._login = MagicMock()
    original_data = {"email": "user@test.com", "password": "secret"}  # nosec B105
    ctx = _make_ctx(
        proxy=proxy,
        site="/ap/some/other/page",
        data=dict(original_data),
    )

    await interceptor.on_request_data(ctx)
    assert ctx.data == original_data


@pytest.mark.asyncio
async def test_on_request_data_no_data():
    """No data: interceptor returns without error."""
    interceptor = AmazonWAFInterceptor()
    ctx = _make_ctx(site="/ap/cvf/verify", data=None)
    await interceptor.on_request_data(ctx)
    assert ctx.data is None


# --- on_response tests ---


@pytest.mark.asyncio
async def test_on_response_cvf_detection():
    """CVF page detected and logged without error."""
    interceptor = AmazonWAFInterceptor()
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = 200
    resp.url = httpx.URL("https://www.amazon.it/ap/cvf/request")
    proxy = MagicMock()
    proxy._login = MagicMock()
    ctx = _make_ctx(proxy=proxy, response=resp)

    # Should not raise
    await interceptor.on_response(ctx)
    assert ctx.short_circuit is None


@pytest.mark.asyncio
async def test_on_response_no_login():
    """Without _login, on_response is a no-op."""
    interceptor = AmazonWAFInterceptor()
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = 200
    resp.url = httpx.URL("https://www.amazon.it/ap/cvf/request")
    proxy = MagicMock(spec=[])  # No _login attribute
    ctx = _make_ctx(proxy=proxy, response=resp)

    await interceptor.on_response(ctx)
    assert ctx.short_circuit is None


# --- on_ajax_html tests ---


@pytest.mark.asyncio
async def test_on_ajax_html_aaut_injection():
    """P shim injected into /aaut/verify/cvf response."""
    interceptor = AmazonWAFInterceptor()
    html = (
        "<html><head></head><body>"
        '<script src="https://abc.token.awswaf.com/captcha.js"></script>'
        "</body></html>"
    )
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/aaut/verify/cvf")
    resp = MagicMock(spec=httpx.Response)
    resp.content = html.encode("utf-8")
    ctx = _make_ctx(request=req, response=resp, body=html.encode("utf-8"))

    await interceptor.on_ajax_html(ctx)
    decoded = ctx.body.decode("utf-8")
    # P shim should be injected
    assert "window.P=window.P||" in decoded
    # AJAX proxy should be injected
    assert "__amzn_host__" in decoded
    # awswaf script src should be rewritten to proxy
    assert "https://abc.token.awswaf.com/" not in decoded


@pytest.mark.asyncio
async def test_on_ajax_html_non_aaut():
    """Non-aaut AJAX: body unchanged."""
    interceptor = AmazonWAFInterceptor()
    original_body = b"<html>Not aaut</html>"
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/ap/signin")
    ctx = _make_ctx(request=req, body=original_body)

    await interceptor.on_ajax_html(ctx)
    assert ctx.body == original_body


@pytest.mark.asyncio
async def test_on_ajax_html_no_body():
    """Empty body: interceptor returns without error."""
    interceptor = AmazonWAFInterceptor()
    req = MagicMock()
    req.url = URL("https://192.168.1.100:8123/auth/proxy/aaut/verify/cvf")
    ctx = _make_ctx(request=req, body=None)

    await interceptor.on_ajax_html(ctx)
    assert ctx.body is None


# --- on_page_html tests ---


@pytest.mark.asyncio
async def test_on_page_html_cvf_injection():
    """Submit blocker + AJAX proxy injected into CVF page."""
    interceptor = AmazonWAFInterceptor()
    html = "<html><head><script>var x=1;</script></head><body>CVF</body></html>"
    resp = MagicMock(spec=httpx.Response)
    resp.url = httpx.URL("https://www.amazon.it/ap/cvf/request")
    ctx = _make_ctx(response=resp, text=html, content_type="text/html")

    await interceptor.on_page_html(ctx)
    # Submit blocker should be injected
    assert "_origSubmit" in ctx.text
    assert "CAPTCHA" in ctx.text
    # AJAX proxy should be injected
    assert "__amzn_host__" in ctx.text
    # Original content preserved
    assert "var x=1;" in ctx.text


@pytest.mark.asyncio
async def test_on_page_html_non_cvf():
    """Non-CVF page: text unchanged."""
    interceptor = AmazonWAFInterceptor()
    html = "<html><head><script>var x=1;</script></head><body>Signin</body></html>"
    resp = MagicMock(spec=httpx.Response)
    resp.url = httpx.URL("https://www.amazon.it/ap/signin")
    ctx = _make_ctx(response=resp, text=html, content_type="text/html")

    await interceptor.on_page_html(ctx)
    assert ctx.text == html


@pytest.mark.asyncio
async def test_on_page_html_no_response():
    """No response: interceptor returns without error."""
    interceptor = AmazonWAFInterceptor()
    ctx = _make_ctx(response=None, text="<html>test</html>")

    await interceptor.on_page_html(ctx)
    assert ctx.text == "<html>test</html>"


@pytest.mark.asyncio
async def test_on_page_html_no_text():
    """Empty text: interceptor returns without error."""
    interceptor = AmazonWAFInterceptor()
    resp = MagicMock(spec=httpx.Response)
    resp.url = httpx.URL("https://www.amazon.it/ap/cvf/request")
    ctx = _make_ctx(response=resp, text="")

    await interceptor.on_page_html(ctx)
    assert ctx.text == ""


# --- /aaut/verify/ap CAPTCHA (email-first /ax/claim step) ---

AP_URL = "https://www.amazon.it/ax/aaut/verify/ap/challenge?aamationToken=T&useDiv=true"
AP_WAF = "abc123.eu-west-1.token.awswaf.com"
AP_PAGE = (
    '<html><head><meta charset="utf-8">'
    '<script src="https://m.media-amazon.com/images/I/app.js"></script></head>'
    f'<body><script src="https://{AP_WAF}/abc123/challenge.js"></script></body></html>'
)


def _ap_ctx(response_url=AP_URL, **kwargs):
    response = MagicMock()
    response.url = URL(response_url)
    return _make_ctx(response=response, **kwargs)


@pytest.mark.asyncio
async def test_ap_challenge_page_is_routed_through_proxy():
    """The challenge page gets the routing shim and a proxied awswaf script."""
    ctx = _ap_ctx(text=AP_PAGE)

    await AmazonWAFInterceptor().on_page_html(ctx)

    # The awswaf script loads through the proxy (absolute URL, so the proxy's
    # relative-URL modifier leaves it alone).
    assert f'src="{PROXY_URL}/__amzn_host__{AP_WAF}/abc123/challenge.js"' in ctx.text
    assert f"https://{AP_WAF}/" not in ctx.text
    # The shim runs before any page script.
    shim = ctx.text.index("<script>(function(){var pp=")
    assert shim == ctx.text.index("<head>") + len("<head>")
    assert shim < ctx.text.index("m.media-amazon.com/images/I/app.js")


@pytest.mark.asyncio
async def test_ap_challenge_ajax_html_is_patched():
    """Script-fetched /aaut/verify/ap HTML gets the same treatment."""
    ctx = _ap_ctx("https://www.amazon.it/aaut/verify/ap?options=%7B%7D", body=AP_PAGE.encode())
    ctx.request.url = URL(f"{PROXY_URL}/aaut/verify/ap?options=%7B%7D")

    await AmazonWAFInterceptor().on_ajax_html(ctx)

    body = ctx.body.decode()
    assert f"/auth/proxy/__amzn_host__{AP_WAF}/abc123/challenge.js" in body
    # The injected shim works in this context too.
    shim = run_shim(body, f"{PROXY_URL}/ax/claim", ["/aaut/verify/ap/x"])
    assert shim["xhr"] == ["/auth/proxy/aaut/verify/ap/x"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url", ["https://www.amazon.it/ap/signin", "https://www.amazon.it/ax/claim"]
)
async def test_ap_challenge_other_pages_untouched(url):
    """Pages other than /aaut/verify/ap are served unchanged."""
    ctx = _ap_ctx(url, text=AP_PAGE, body=AP_PAGE.encode())
    interceptor = AmazonWAFInterceptor()

    await interceptor.on_page_html(ctx)
    await interceptor.on_ajax_html(ctx)

    assert ctx.text == AP_PAGE
    assert ctx.body == AP_PAGE.encode()


@pytest.mark.asyncio
async def test_ap_challenge_shim_not_added_to_cvf_pages():
    """CVF pages keep the existing CVF handling only."""
    ctx = _ap_ctx("https://www.amazon.it/ap/cvf/request", text=AP_PAGE)

    await AmazonWAFInterceptor().on_page_html(ctx)

    assert "[AMP] CVF form submit BLOCKED" in ctx.text  # CVF handling ran
    assert "var realPath=" not in ctx.text  # the AAUT shim's marker


@pytest.mark.asyncio
async def test_ap_challenge_keeps_percent_encoding():
    """Encoded characters stay encoded; a decoded %23 would become a fragment."""
    ctx = _ap_ctx("https://www.amazon.it/ax/aaut/verify/ap/a%20b?token=A%23B", text=AP_PAGE)

    await AmazonWAFInterceptor().on_page_html(ctx)

    href = run_shim(ctx.text, f"{PROXY_URL}/ax/claim", [])["href"]
    assert href == f"{PROXY_URL}/ax/aaut/verify/ap/a%20b?token=A%23B"
    assert URL(href).fragment == ""


AP_URLS = [
    "/aaut/verify/ap?options=%7B%7D",  # root-relative Amazon path
    "/ait/voucher",  # same-host AWS WAF path
    f"https://{AP_WAF}/abc123/verify",  # AWS WAF host
    "https://fls-eu.amazon.it/1/batch",  # subdomain of the proxy's target domain
    "https://www.amazon.it/ax/claim?x=1",  # the proxy's target host
    "https://www.amazon.com.mx/gp/x",  # another storefront: not routable, left alone
    "https://m.media-amazon.com/images/I/a.png",  # static asset: left alone
    "verify?c=2",  # relative: resolves inside the proxy once the address bar is fixed
]


def _expected(pp):
    return [
        "/aaut/verify/ap?options=%7B%7D" if pp == "" else f"{pp}/aaut/verify/ap?options=%7B%7D",
        f"{pp}/__amzn_host__{AP_WAF}/ait/voucher",
        f"{pp}/__amzn_host__{AP_WAF}/abc123/verify",
        f"{pp}/__amzn_host__fls-eu.amazon.it/1/batch",
        f"{pp}/ax/claim?x=1",
        "https://www.amazon.com.mx/gp/x",
        "https://m.media-amazon.com/images/I/a.png",
        "verify?c=2",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("access_url", "pp"),
    [
        (PROXY_URL, "/auth/proxy"),
        (URL("https://ha.example:8123/"), ""),  # proxy mounted at /
        # Percent-encoded mount: the shim compares against location.pathname, which stays encoded.
        (URL("https://ha.example:8123/proxy%20mount"), "/proxy%20mount"),
    ],
)
async def test_ap_challenge_shim_routing(access_url, pp):
    """Execute the shim: every request lands where the proxy can serve it."""
    ctx = _ap_ctx(text=AP_PAGE, access_url=access_url)
    await AmazonWAFInterceptor().on_page_html(ctx)

    origin = str(access_url.origin())
    result = run_shim(ctx.text, f"{origin}{pp}/ax/claim?openid.mode=x", AP_URLS)

    challenge = f"{origin}{pp}/ax/aaut/verify/ap/challenge?aamationToken=T&useDiv=true"
    assert result["href"] == challenge
    # Relative URLs now resolve inside the proxy, under the real challenge path.
    assert urljoin(challenge, "verify?c=2") == f"{origin}{pp}/ax/aaut/verify/ap/verify?c=2"
    # Every way the page can send a request is routed the same way.
    for channel in ("xhr", "fetch", "fetchRequest", "beacon", "formSubmit", "formEvent"):
        assert result[channel] == _expected(pp), channel
    # Page code still sees the URLs it asked for.
    assert result["responseURL"] == AP_URLS
    assert result["fetchUrl"] == [
        url if url != sent else "browser-saw" for url, sent in zip(AP_URLS, _expected(pp))
    ]
    # AWS WAF's /problem request reports the Amazon domain, not the proxy's.
    problem = run_shim(
        ctx.text, f"{origin}{pp}/ax/claim", [f"https://{AP_WAF}/abc/problem?domain=ha.example"]
    )
    assert problem["fetch"] == [f"{pp}/__amzn_host__{AP_WAF}/abc/problem?domain=www.amazon.it"]


@pytest.mark.asyncio
async def test_ap_challenge_shim_routes_only_hosts_on_request_accepts():
    """Every /__amzn_host__ URL the shim produces passes on_request's allowlist."""
    interceptor = AmazonWAFInterceptor()
    ctx = _ap_ctx(text=AP_PAGE)
    await interceptor.on_page_html(ctx)
    rewritten = run_shim(ctx.text, f"{PROXY_URL}/ax/claim", AP_URLS)["xhr"]

    routed = [u for u in rewritten if "/__amzn_host__" in u]
    assert len(routed) == 3
    for url in routed:
        req = MagicMock()
        req.url = URL(f"{PROXY_URL.origin()}{url}")
        req.query_string = req.url.query_string
        route = _make_ctx(request=req)
        await interceptor.on_request(route)
        assert route.short_circuit is None, url
        assert URL(route.site).host in (AP_WAF, "fls-eu.amazon.it")
    # A storefront outside the proxy's target domain is not rewritten into a route
    # that on_request would reject.
    assert "https://www.amazon.com.mx/gp/x" in rewritten


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("page", "before_shim"),
    [
        ('<body><p>x</p><script src="/a.js"></script></body>', "<body><p>x</p>"),
        ("<body><p>x</p></body>", ""),
    ],
)
async def test_ap_challenge_shim_without_head(page, before_shim):
    """Without a <head>, the shim still runs before any page script."""
    ctx = _ap_ctx(text=page)

    await AmazonWAFInterceptor().on_page_html(ctx)

    assert ctx.text.startswith(before_shim + "<script>(function(){var pp=")
    assert ctx.text.endswith(page[len(before_shim) :])


def test_ap_challenge_shim_escapes_script_values():
    """A literal "</script>" in any value can't close the injected <script>.

    The interceptor itself passes yarl's percent-encoded forms, so this guards the
    shim builder directly with a raw (unencoded) URL.
    """
    raw = URL(
        "https://www.amazon.it/ax/aaut/verify/ap/</script>?x=</script><script>evil()</script>",
        encoded=True,
    )
    shim = _ap_challenge_shim("/auth/</script>", raw, "", "www.amazon.it", "x</script>")

    assert shim.startswith("<script>") and shim.endswith("</script>")
    assert shim.count("</script>") == 1  # only the shim's own closing tag
    # ...and it still runs, with the values intact.
    href = run_shim(shim, f"{PROXY_URL}/ax/claim", [])["href"]
    assert URL(href).raw_path == "/auth/%3C/script%3E/ax/aaut/verify/ap/%3C/script%3E"


@pytest.mark.asyncio
async def test_ap_challenge_patch_failure_serves_original(caplog):
    """A patching error is logged and the original page/body is served."""
    ctx = _ap_ctx(text=AP_PAGE, body=AP_PAGE.encode())
    interceptor = AmazonWAFInterceptor()

    with patch(
        "authcaptureproxy.examples.amazon_waf._patch_ap_challenge",
        side_effect=ValueError("boom"),
    ):
        await interceptor.on_page_html(ctx)
        await interceptor.on_ajax_html(ctx)

    assert ctx.text == AP_PAGE
    assert ctx.body == AP_PAGE.encode()
    assert caplog.text.count("CAPTCHA") == 2
