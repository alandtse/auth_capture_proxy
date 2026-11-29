"""Synthetic Amazon split-login regressions; no Amazon network requests."""

from urllib.parse import parse_qs

import httpx
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from bs4 import BeautifulSoup
from yarl import URL

from authcaptureproxy import AuthCaptureProxy


def _form(action, field, app_action):
    return (
        f'<form name="signIn" method="post" action="{action}">'
        f'<input type="hidden" name="appAction" value="{app_action}">'
        '<input type="hidden" name="workflowState" value="synthetic-state">'
        f'<input name="{field}"><button type="submit">Continue</button></form>'
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("domain", ["www.amazon.com", "www.amazon.co.uk"])
@pytest.mark.parametrize(
    "password_action",
    ["/ap/signin", "absolute", "../ap/signin?arb=PWD&amp;step=2", "?arb=PWD&amp;step=2"],
)
async def test_claim_then_password(domain, password_action):
    """Rewrite both forms and retain redirect cookies and each submitted payload."""
    origin = f"https://{domain}"
    if password_action == "absolute":  # nosec B105 - synthetic test value
        password_action = origin + "/ap/signin"
    calls = []

    def upstream(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(
                302,
                headers={
                    "Location": "/ap/signin?stage=email",
                    "Set-Cookie": "session-id=synthetic; Path=/; Secure",
                },
            )
        if len(calls) == 2:
            return httpx.Response(
                200, text=_form("/ax/claim?arb=EMAIL&amp;step=1", "email", "SIGNIN_CLAIM_COLLECT")
            )
        if len(calls) == 3:
            return httpx.Response(
                200,
                text=_form(password_action, "password", "SIGNIN_PWD_COLLECT"),
                headers={"Set-Cookie": "claim-token=synthetic; Path=/; Secure"},
            )
        return httpx.Response(200, text='<input name="otpCode">')

    def html_upstream(request):
        response = upstream(request)
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        return response

    # Use a real HTTPX client so redirects, method selection and cookie scoping run.
    async with httpx.AsyncClient(transport=httpx.MockTransport(html_upstream)) as session:
        proxy = AuthCaptureProxy(
            URL("http://127.0.0.1/proxy"), URL(origin + "/ap/register"), session=session
        )
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", proxy.all_handler)
        async with TestClient(TestServer(app)) as browser:
            proxy._proxy_url = browser.make_url("/proxy")
            headers = {"Sec-Fetch-Mode": "navigate", "Cookie": "ha-session=must-not-forward"}
            response = await browser.get("/proxy", headers=headers)
            for field, value, action in [
                ("email", "synthetic@example.invalid", "SIGNIN_CLAIM_COLLECT"),
                ("password", "synthetic-password", "SIGNIN_PWD_COLLECT"),
            ]:
                assert response.status == 200
                assert "Set-Cookie" not in response.headers
                form = BeautifulSoup(await response.text(), "html.parser").find("form")
                target = URL(form["action"])
                assert target.origin() == proxy.access_url().origin()
                expected = URL(origin + "/ax/claim?arb=EMAIL&step=1")
                if field == "password":
                    expected = expected.join(URL(password_action.replace("&amp;", "&")))
                assert target.path == "/proxy" + expected.path
                assert target.query == expected.query
                payload = {tag["name"]: tag.get("value", "") for tag in form.find_all("input")}
                payload[field] = value
                assert payload["appAction"] == action
                response = await browser.post(target.path_qs, data=payload, headers=headers)
            assert 'name="otpCode"' in await response.text()

    assert [req.method for req in calls] == ["GET", "GET", "POST", "POST"]
    assert str(calls[2].url) == origin + "/ax/claim?arb=EMAIL&step=1"
    assert str(calls[3].url) == str(expected)
    email_data = parse_qs(calls[2].content.decode())
    password_data = parse_qs(calls[3].content.decode())
    assert email_data == {
        "email": ["synthetic@example.invalid"],
        "appAction": ["SIGNIN_CLAIM_COLLECT"],
        "workflowState": ["synthetic-state"],
    }
    assert password_data == {
        "password": ["synthetic-password"],
        "appAction": ["SIGNIN_PWD_COLLECT"],
        "workflowState": ["synthetic-state"],
    }
    assert "session-id=synthetic" in calls[2].headers["cookie"]
    assert "claim-token=synthetic" in calls[3].headers["cookie"]
    assert all("ha-session" not in req.headers.get("cookie", "") for req in calls)


AP_CHALLENGE = "/ax/aaut/verify/ap/challenge?aamationToken=SYNTHETIC&locale=en-US&useDiv=true"
WAF_HOST = "abc123.us-east-1.token.awswaf.com"


@pytest.mark.asyncio
@pytest.mark.parametrize("mount", ["/proxy", "/auth/alexamedia/proxy/FLOW1"])
async def test_claim_answered_with_aaut_captcha(mount):
    """The /ax/claim -> /aaut/verify/ap CAPTCHA page and its requests stay in the proxy."""
    from authcaptureproxy.examples.amazon_waf import AmazonWAFInterceptor

    origin = "https://www.amazon.com"
    calls = []
    challenge = (
        "<html><head><meta charset='utf-8'>"
        f"<script src='https://{WAF_HOST}/abc123/challenge.js'></script></head>"
        "<body><div id='aa-challenge-whole-page-iframe'></div>"
        "<script>fetch('/aaut/verify/ap?options=%7B%7D')</script></body></html>"
    )

    def upstream(request):
        calls.append(request)
        path = request.url.path
        if path == "/ap/register":
            body = _form("/ax/claim?arb=EMAIL", "email", "SIGNIN_CLAIM_COLLECT")
        elif path == "/ax/claim":
            return httpx.Response(302, headers={"Location": AP_CHALLENGE})
        elif path == "/ax/aaut/verify/ap/challenge":
            body = challenge
        else:  # the CAPTCHA's own requests, proxied back to Amazon / AWS WAF
            body = "ok"
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html; charset=utf-8"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as session:
        proxy = AuthCaptureProxy(
            URL(f"http://127.0.0.1{mount}"), URL(origin + "/ap/register"), session=session
        )
        proxy.interceptors = [AmazonWAFInterceptor()]
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", proxy.all_handler)
        async with TestClient(TestServer(app)) as browser:
            proxy._proxy_url = browser.make_url(mount)
            nav = {"Sec-Fetch-Mode": "navigate"}
            page = await browser.get(mount, headers=nav)
            form = BeautifulSoup(await page.text(), "html.parser").find("form")
            response = await browser.post(
                URL(form["action"]).path_qs,
                data={"email": "synthetic@example.invalid", "appAction": "SIGNIN_CLAIM_COLLECT"},
                headers=nav,
            )
            html = await response.text()

            # The challenge page is served with the routing shim before any page script.
            assert html.index("<script>(function(){var pp=") < html.index("challenge.js")
            assert f'var pp="{mount}";' in html
            assert 'var realPath="/ax/aaut/verify/ap/challenge";' in html
            assert 'var amazonHost="www.amazon.com";' in html
            # The awswaf script loads through the proxy, and the proxy's own URL
            # modifiers didn't prefix it a second time.
            waf_src = BeautifulSoup(html, "html.parser").find("script", src=True)["src"]
            assert URL(waf_src).path == f"{mount}/__amzn_host__{WAF_HOST}/abc123/challenge.js"
            assert URL(waf_src).origin() == proxy.access_url().origin()

            # What the shim turns the page's requests into reaches the right upstream.
            ajax = {"Sec-Fetch-Mode": "cors"}
            await browser.get(f"{mount}/aaut/verify/ap?options=%7B%7D", headers=ajax)
            await browser.get(URL(waf_src).path, headers=ajax)

    urls = [str(c.url) for c in calls]
    assert urls[:3] == [
        origin + "/ap/register",
        origin + "/ax/claim?arb=EMAIL",
        origin + AP_CHALLENGE,
    ]
    assert urls[3] == origin + "/aaut/verify/ap?options=%7B%7D"
    assert urls[4] == f"https://{WAF_HOST}/abc123/challenge.js"
