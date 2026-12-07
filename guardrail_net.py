#!/usr/bin/env python3
#=============================================================================
# Guardrail Net — HTTP(S)-only outbound requests
#=============================================================================
# urllib.request.urlopen follows file://, ftp:// and data: URLs and will
# follow redirects to ftp://. A tampered model-endpoint setting could then
# read local files (file:///etc/shadow) into a model request or response.
# Every outbound call to a model provider goes through urlopen_http(), which
# only speaks http/https, also across redirects.
#=============================================================================

import ssl
import urllib.error
import urllib.request
from typing import Optional, Union
from urllib.parse import urlparse

ALLOWED_SCHEMES = ("http", "https")


class _CheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to http/https on a non-private address.

    The first URL is checked by guardrail_auth.validate_model_url, but a public
    server could answer with a redirect to 169.254.169.254 or 10.x, so every
    hop is checked again with the same rules.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urlparse(newurl).scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise urllib.error.HTTPError(newurl, code, f"redirect to non-HTTP(S) URL refused: {scheme}", headers, fp)
        from guardrail_auth import is_url_private  # lazy: guardrail_auth is heavier
        if is_url_private(newurl):
            raise urllib.error.HTTPError(newurl, code, "redirect to a private/internal address refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(context: Optional[ssl.SSLContext] = None) -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler(), urllib.request.HTTPHandler(),
                    urllib.request.HTTPSHandler(context=context or ssl.create_default_context()),
                    urllib.request.HTTPDefaultErrorHandler(),
                    _CheckedRedirectHandler(),
                    urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def urlopen_http(req: Union[str, urllib.request.Request], timeout: float = 30,
                 context: Optional[ssl.SSLContext] = None):
    """urlopen() restricted to http/https. Raises ValueError otherwise."""
    url = req.full_url if isinstance(req, urllib.request.Request) else req
    scheme = urlparse(url).scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Refusing non-HTTP(S) URL scheme: {scheme or '(none)'}")
    return _build_opener(context).open(req, timeout=timeout)
