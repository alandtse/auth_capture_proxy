#  SPDX-License-Identifier: Apache-2.0
"""
Python Package for auth capture proxy.

Helper files.
"""

import json
import logging
import re
from asyncio import iscoroutinefunction
from typing import Any, Callable, Dict, List, Mapping, Text, Union

import httpx
from aiohttp import ClientResponse
from multidict import MultiDict, MultiDictProxy
from yarl import URL

_LOGGER = logging.getLogger(__name__)


_URL_HEADERS = {"referer", "location", "content-location", "refresh", "link"}
_SECRET_HEADER = re.compile(
    r"cookie|auth|token|secret|session|key|csrf|xsrf|aamation", re.IGNORECASE
)


def redact_url(url: Any) -> str:
    """Return a url for logging, with its credentials, query values and fragment hidden.

    Args:
        url (Any): The url, as a string or anything whose str() is a url.
    """
    result = re.sub(r"^([a-z][a-z0-9+.-]*://)[^/?#@]*@", r"\1***@", str(url), flags=re.IGNORECASE)
    result = re.sub(r"#.+", "#***", result, flags=re.DOTALL)
    return re.sub(
        r"(?<=[?&])([^=&#]*)(=?)[^&#]*",
        lambda match: f"{match[1]}=***" if match[2] else "***" if match[1] else "",
        result,
    )


def redact_names(data: Mapping[str, Any]) -> List[str]:
    """Return the field names of submitted data for logging.

    A body sent with the wrong type can end up as a field name, so unusual ones are hidden.

    Args:
        data (Mapping[str, Any]): The submitted data.
    """
    return [name if re.fullmatch(r"[\w.:\[\]-]{1,64}", str(name)) else "***" for name in data]


def redact_headers(headers: Mapping[str, Any]) -> Dict[str, Any]:
    """Return headers for logging, with credentials hidden.

    Args:
        headers (Mapping[str, Any]): The request or response headers.
    """
    result: Dict[str, Any] = {}
    for name, value in headers.items():
        if name.lower() in _URL_HEADERS or name.lower().endswith(("url", "uri")):
            result[name] = redact_url(value)
        else:
            result[name] = "***" if _SECRET_HEADER.search(name) else value
    return result


def print_resp(resp: Union[httpx.Response, ClientResponse]) -> None:
    """Print response info.

    Args:
        resp (httpx.Response): The client response to show

    Returns:
        None
    """
    if not isinstance(resp, httpx.Response):
        return print_resp_aiohttp(resp)
    if resp.history:
        for item in resp.history:
            _LOGGER.debug("%s: redirected from\n%s", item.request.method, redact_url(item.url))
    url = resp.request.url
    method = resp.request.method
    status = resp.status_code
    reason = resp.reason_phrase
    headers = redact_headers(resp.request.headers)
    _LOGGER.debug(
        "%s: \n%s with\n%s\nreturned %s:%s with response %s",
        method,
        redact_url(url),
        json.dumps(headers),
        status,
        reason,
        redact_headers(resp.headers),
    )


def print_resp_aiohttp(resp: ClientResponse) -> None:
    """Print response info.

    Args:
        resp (ClientResponse): The client response to show

    Returns:
        None
    """
    if resp.history:
        for item in resp.history:
            _LOGGER.debug("%s: redirected from\n%s", item.method, redact_url(item.url))
    url = resp.request_info.url
    method = resp.request_info.method
    status = resp.status
    reason = resp.reason
    headers = redact_headers(resp.request_info.headers)
    _LOGGER.debug(
        "%s: \n%s with\n%s\nreturned %s:%s with response %s",
        method,
        redact_url(url),
        json.dumps(headers),
        status,
        reason,
        redact_headers(resp.headers),
    )


async def run_func(func: Callable, name: Text = "", *args, **kwargs) -> Any:
    """Run any function or coroutine.

    Args:
        func (Callable): Func to run
        name (Text, optional): Name for function. Defaults to "".

    Returns:
        Any: Result of running the function
    """
    result = None
    unknown_name = repr(func)
    if name:
        name = name
    else:
        try:
            # get function name
            name = func.__name__
        except AttributeError:
            # check partial
            try:
                name = func.func.__name__  # type: ignore[attr-defined]
            except AttributeError:
                # unknown
                name = unknown_name
    if iscoroutinefunction(func) or getattr(func, "func", None) and iscoroutinefunction(func.func):  # type: ignore[attr-defined]
        _LOGGER.debug("Running coroutine %s", name)
        result = await func(*args, **kwargs)
    else:
        _LOGGER.debug("Running function %s", name)
        result = func(*args, **kwargs)
    return result


def swap_url(
    ignore_query: bool = True,
    old_url: URL = URL(""),  # noqa: B008
    new_url: URL = URL(""),  # noqa: B008
    url: URL = URL(""),  # noqa: B008
) -> URL:
    """Swap any instances of the old url with the new url. Will not replace query info.

    Args:
        ignore_query (bool): Whether the url.query should be ignored. Defaults to True.
        old_url (URL): Old url to find and replace. If there is any additional path, it will be added to the new_url.
        new_url (URL): New url to replace.
        url (URL): url to modify
    """
    if isinstance(old_url, str):
        old_url = URL(old_url)
    if isinstance(new_url, str):
        new_url = URL(new_url)
    if isinstance(url, str):
        url = URL(url)
    old_url_string: Text = str(old_url.with_query({}))
    new_url_string: Text = str(new_url.with_query({}))
    old_query: MultiDictProxy = url.query
    url_string = str(url.with_query({}))
    # ensure both paths end with "/" if one of them does
    if (
        new_url_string
        and new_url_string[-1] == "/"
        and old_url_string
        and old_url_string[-1] != "/"
    ):
        old_url_string += "/"
    elif (
        old_url_string
        and old_url_string[-1] == "/"
        and new_url_string
        and new_url_string[-1] != "/"
    ):
        new_url_string += "/"
    if ignore_query:
        result = URL(url_string.replace(old_url_string, new_url_string))
        # clean up any // in path
        return result.with_path(re.sub(r"/+", "/", result.path)).with_query(old_query)
    new_query = {}
    for key, value in old_query.items():
        if value:
            new_query[key] = value.replace(old_url_string, new_url_string)
    result = URL(url_string.replace(old_url_string, new_url_string))
    return result.with_path(re.sub(r"/+", "/", result.path)).update_query(new_query)


def prepend_url(base_url: URL, url: URL, encoded: bool = False) -> URL:
    """Prepend the url.

    Args:
        base_url (URL): Base URL to prepend. The URL must end with a "/" so it's a folder or domain.
        url (URL): url to prepend
        encoded (bool): Whether to treat the url as already encoded. This may be needed if the url is JavaScript.
    """
    if isinstance(base_url, str):
        base_url = URL(base_url)
    if isinstance(url, str):
        url = URL(url)
    if base_url.name:
        _LOGGER.debug('Base URL is to file "%s", treating as path', base_url.name)
        base_url = base_url.with_path(f"{base_url.path}/")
    if not url.is_absolute():
        query = url.query
        path = url.path
        return base_url.with_path(
            re.sub(r"/+", "/", f"{base_url.path}/{path}"), encoded=encoded
        ).with_query(query)
    return url


def replace_empty_url(new_url: URL, url: URL) -> URL:
    """Replace the empty url with new_url if and only if empty.

    Args:
        new_url (URL): New URL to use if url is blank
        url (URL): url to replace if empty
    """
    if isinstance(new_url, str):
        new_url = URL(new_url)
    if isinstance(url, str):
        url = URL(url)
    if str(url) == "":
        return new_url
    return url


def get_nested_dict_keys(
    nested_dict: Mapping[Text, Union[Callable, Dict[Text, Callable]]],
) -> List[Text]:
    """Get list of nested dict keys.

    Args:
        nested_dict (Mapping[Text, Union[Callable, Dict[Text, Callable]]]): The dictionary to parse.

    Returns:
        List[Text]: List of keys from dictionary.
    """
    result: List[Text] = []
    for key, value in nested_dict.items():
        if isinstance(value, dict):
            result += get_nested_dict_keys(value)
        else:
            result.append(key)
    return result


def get_content_type(resp: httpx.Response) -> str:
    """Get content_type from httpx Response.

    Args:
        resp (httpx.Response): Response from httpx request

    Returns:
        str: The content_type
    """
    content_type = ""
    content_type_string = resp.headers.get("content-type")
    if content_type_string and ";" in content_type_string:
        content_type = content_type_string.split(";")[0].strip()
    elif content_type_string:
        content_type = content_type_string
    return content_type


def convert_multidict_to_dict(
    multidict: Union[MultiDict, MultiDictProxy], flat: bool = False
) -> dict:
    """Convert a multdict to a dict for httpx.

    https://www.python-httpx.org/quickstart/#sending-form-encoded-data

    Args:
        multidict (MultiDict | MultiDictProxy): The multidict to convert
        flat (bool): whether to create a list for duplicates or keep last

    Returns:
        dict: A dictionary where duplicate keys will be added as a list or flattened
    """
    result: dict = {}
    for k, v in multidict.items():
        if k in result and not flat:
            if not isinstance(result[k], list):
                result[k] = [result[k]]
            result[k].append(v)
        else:
            result[k] = v
    return result
