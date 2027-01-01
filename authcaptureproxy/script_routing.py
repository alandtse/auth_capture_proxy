#  SPDX-License-Identifier: Apache-2.0
"""
Python Package for auth capture proxy.

Interceptor that keeps requests made by a page's JavaScript inside the proxy.

The proxy rewrites urls in the html it serves, but it can't see urls that scripts build in
the browser. A script asking for "/api/login" would reach the proxy's own web server (e.g.,
Home Assistant) instead of the site. This interceptor adds a small script to every page that
redirects those requests to the proxy.
"""

import json
import logging
import re
from html.parser import HTMLParser
from typing import List, Optional, Text, Tuple

from yarl import URL

from authcaptureproxy.interceptor import BaseInterceptor, InterceptContext

_LOGGER = logging.getLogger(__name__)

# Runs in the browser before any of the page's own scripts.
#   mount:    path of the proxy without a trailing slash, "" if it is at the root
#   host:     host (and port) of the site
#   page:     path and query of this page within the proxy
#   moved:    whether the proxy followed a redirect to get here
_SCRIPT = r"""(function (mount, host, page, moved) {
  "use strict";
  var getter = function (type, property) {
    return Object.getOwnPropertyDescriptor(window[type].prototype, property).get;
  };
  var setAttribute = Element.prototype.setAttribute;
  var policy;

  // The proxy follows redirects itself, so the address may not be this page's. Correct it
  // so that relative urls resolve as they would on the site.
  try {
    if (moved || location.pathname !== page.split("?")[0])
      history.replaceState(history.state, "", page + location.hash);
  } catch (e) {}

  // Return the url to use for a request: unchanged unless it would miss the proxy.
  function route(url) {
    try {
      var text = String(url);
      if (!text.trim()) return url;
      var u = new URL(text, document.baseURI);
      if (u.protocol !== "http:" && u.protocol !== "https:") return url;
      if (u.host === location.host) {
        if (u.pathname === mount || u.pathname.indexOf(mount + "/") === 0) return url;
      } else if (u.host !== host) return url;
      // These would control the proxy itself
      if (/^\/+(stop|resume)$/.test(u.pathname)) return url;
      var routed = location.origin + mount + u.pathname + u.search + u.hash;
      if (!window.TrustedScriptURL || !(url instanceof TrustedScriptURL)) return routed;
      policy = policy || trustedTypes.createPolicy("authcaptureproxy", {
        createScriptURL: function (value) { return value; },
      });
      return policy.createScriptURL(routed);
    } catch (e) {
      return url;
    }
  }
  // Run a function before (or after) object[name]. Proxies keep its name, length and source.
  function hook(object, name, before, after) {
    if (!object || typeof object[name] !== "function") return;
    object[name] = new Proxy(object[name], {
      apply: function (target, self, args) {
        if (before) before(self, args);
        var result = Reflect.apply(target, self, args);
        if (after) after();
        return result;
      },
    });
  }
  function routeArgument(index) {
    return function (self, args) {
      var value = args[index];
      if (value != null && !(typeof value === "object" && "method" in value)) args[index] = route(value);
    };
  }
  hook(window, "fetch", routeArgument(0));
  hook(window, "open", routeArgument(0));
  hook(XMLHttpRequest.prototype, "open", routeArgument(1));
  hook(Navigator.prototype, "sendBeacon", routeArgument(0));
  hook(History.prototype, "pushState", routeArgument(2));
  hook(History.prototype, "replaceState", routeArgument(2));
  ["Request", "Worker", "SharedWorker", "Audio"].forEach(function (name) {
    if (!window[name]) return;
    window[name] = new Proxy(window[name], {
      construct: function (target, args, newTarget) {
        routeArgument(0)(null, args);
        return Reflect.construct(target, args, newTarget);
      },
    });
  });

  // Urls that are routed when a script sets them. Links are not among them, because scripts
  // also use links to parse urls.
  [
    ["HTMLScriptElement", "src"], ["HTMLImageElement", "src"], ["HTMLIFrameElement", "src"],
    ["HTMLMediaElement", "src"], ["HTMLSourceElement", "src"], ["HTMLEmbedElement", "src"],
    ["HTMLLinkElement", "href"], ["HTMLFormElement", "action"],
    ["HTMLButtonElement", "formAction"], ["HTMLInputElement", "formAction"],
    ["HTMLInputElement", "src"],
  ].forEach(function (entry) {
    var prototype = window[entry[0]] && window[entry[0]].prototype, name = entry[1];
    var property = prototype && Object.getOwnPropertyDescriptor(prototype, name);
    if (!property || !property.set) return;
    Object.defineProperty(prototype, name, {
      configurable: true, enumerable: property.enumerable, get: property.get,
      set: function (value) { property.set.call(this, route(value)); },
    });
    var next = prototype.setAttribute;
    prototype.setAttribute = function (attribute, value) {
      var ours = String(attribute).toLowerCase() === name.toLowerCase();
      return next.call(this, attribute, ours ? route(value) : value);
    };
  });

  // Links are routed when used, and so are forms that came from inserted html.
  var getHref = getter("HTMLAnchorElement", "href"), getAreaHref = getter("HTMLAreaElement", "href");
  var getAction = getter("HTMLFormElement", "action");
  function fix(element, name, url) {
    var routed = route(url);
    if (routed !== url) setAttribute.call(element, name, routed);
  }
  function fixLink(node) {
    if (node instanceof HTMLAnchorElement) {
      if (node.hasAttribute("href")) fix(node, "href", getHref.call(node));
    } else if (node instanceof HTMLAreaElement) {
      if (node.hasAttribute("href")) fix(node, "href", getAreaHref.call(node));
    }
  }
  function fixForm(form) {
    // A field named "action" would hide the property, so read it through the prototype
    if (form instanceof HTMLFormElement && form.hasAttribute("action"))
      fix(form, "action", getAction.call(form));
  }
  function onClick(event) { event.composedPath().forEach(fixLink); }
  function onSubmit(event) {
    fixForm(event.target);
    if (event.submitter && event.submitter.hasAttribute("formaction"))
      fix(event.submitter, "formaction", event.submitter.formAction);
  }
  // Assignments to location can't be hooked, but newer browsers announce them.
  function onNavigate(event) {
    if (!event.cancelable || event.formData || event.downloadRequest != null) return;
    if (event.destination.sameDocument) return;
    if (event.navigationType !== "push" && event.navigationType !== "replace") return;
    var url = event.destination.url, routed = route(url);
    if (routed === url) return;
    event.preventDefault();
    location[event.navigationType === "replace" ? "replace" : "assign"](routed);
  }
  function listen() {
    // Before and after the page's own handlers, since they may change the url
    [true, false].forEach(function (capture) {
      window.addEventListener("click", onClick, capture);
      window.addEventListener("auxclick", onClick, capture);
      window.addEventListener("submit", onSubmit, capture);
    });
    if (window.navigation && navigation.addEventListener)
      navigation.addEventListener("navigate", onNavigate);
  }
  listen();
  // Replacing the document removes its listeners. Adding one that is still there does nothing.
  ["open", "write", "writeln"].forEach(function (name) {
    hook(Document.prototype, name, null, listen);
  });
  hook(HTMLFormElement.prototype, "submit", fixForm);
  // Links that aren't in the document, as often used for downloads
  hook(HTMLElement.prototype, "click", fixLink);
  hook(EventTarget.prototype, "dispatchEvent", function (self, args) {
    if (args[0] && args[0].type === "click") fixLink(self);
  });
})"""


class _ScriptPosition(HTMLParser):
    """Find where a script can be added so that it runs first and the page stays valid.

    That is inside <head> if there is one, otherwise after <html> or the doctype. A script
    ahead of the doctype would switch the page to quirks mode.
    """

    def __init__(self, html: Text) -> None:
        """Parse the start of the page.

        Args:
            html (Text): The page
        """
        super().__init__(convert_charrefs=False)
        self.position = 0
        self._html = html[:65536]
        self._lines = [0, *(match.end() for match in re.finditer("\n", self._html))]
        self._found = False
        self.feed(self._html)

    def _start(self) -> int:
        line, column = self.getpos()
        return self._lines[line - 1] + column

    def handle_decl(self, decl: str) -> None:
        """Move past the doctype."""
        if not self._found:
            self.position = self._html.index(">", self._start()) + 1

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        """Move past <html> and <head>, and stop at anything else."""
        if not self._found and tag in ("html", "head"):
            self.position = self._start() + len(self.get_starttag_text() or "")
        self._found = self._found or tag != "html"


class ScriptRoutingInterceptor(BaseInterceptor):
    """Route requests made by a page's JavaScript through the proxy.

    Covers fetch, XMLHttpRequest, sendBeacon, workers, scripts, images, frames and styles whose
    url is set by a script, links, forms, window.open, and, in browsers with the Navigation
    API, changes of location.

    Urls of the site are routed, and so is every path on the proxy's own origin outside the
    proxy. Pages therefore can't link to other parts of an application that shares the origin.
    Other hosts are left alone.

    Not covered:

    * images and frames in html that a script inserts, srcset, and urls in css
    * absolute paths imported by JavaScript modules, and requests made inside workers
    * scripts in about:blank and srcdoc frames or windows
    * EventSource and WebSockets, which the proxy doesn't support
    * scripts that compare location with the site's own address
    * sites with paths that start with the proxy's own path, or that use /stop or /resume
    * sites whose Content-Security-Policy blocks it, when using ``preserve_headers``

    To use it: ``proxy.interceptors = [ScriptRoutingInterceptor()]``
    """

    async def on_page_html(self, ctx: InterceptContext) -> None:
        """Add the script to the page, ahead of the page's own scripts."""
        if not ctx.text or ctx.response is None:
            return
        page = URL(str(ctx.response.url), encoded=True)
        if page.host != ctx.proxy.host_url.host:
            # The proxy would send this page's requests to a different host
            _LOGGER.debug("Not routing scripts for a page from %s", page.host)
            return
        arguments = ", ".join(
            # "<" is escaped so a url can't close the script element
            json.dumps(value).replace("<", "\\u003c")
            for value in (
                ctx.proxy.access_url().raw_path.rstrip("/"),
                _browser_host(page),
                ctx.proxy.proxied_path(page),
                bool(ctx.response.history),
            )
        )
        script = f"<script>{_SCRIPT}({arguments});</script>"
        position = _ScriptPosition(ctx.text).position
        ctx.text = ctx.text[:position] + script + ctx.text[position:]


def _browser_host(url: URL) -> str:
    """Return the host as JavaScript's URL.host gives it, without a default port."""
    host = url.raw_host or ""
    if ":" in host:
        host = f"[{host}]"
    return host if url.is_default_port() else f"{host}:{url.port}"
