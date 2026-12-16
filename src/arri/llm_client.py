"""
Client for an AI model. The client does not depend on one supplier.

The client speaks the OpenAI-compatible chat completions protocol
(``POST {base_url}/chat/completions``). This is not a decision to use OpenAI.
Almost all suppliers and all local model servers accept this protocol. Thus one
client is sufficient for all of them:

    OpenRouter      https://openrouter.ai/api/v1
    Ollama          http://localhost:11434/v1
    LM Studio       http://localhost:1234/v1
    llama.cpp       http://localhost:8080/v1
    vLLM            http://localhost:8000/v1
    OpenAI          https://api.openai.com/v1
    Anthropic       https://api.anthropic.com/v1   (compatible endpoint)

Three settings select the supplier: ``base_url``, ``model`` and ``api_key``.
Nothing else changes. A remote service and a local model use the same code. There
is no special condition for one or the other.

This module uses ``urllib`` from the standard library. It does not use a supplier
SDK. There are three reasons:
- The request is one JSON POST.
- The project already uses ``urllib`` for the Microsoft Graph requests.
- The list of requirements becomes shorter, not longer.

Be accurate about privacy. This tool must connect to ``management.azure.com`` and
to ``graph.microsoft.com``. That is its function. Thus the tool does use the
network. This module gives a smaller guarantee: analysis data goes only to the
endpoint that you configure. ARRI examines only the address of the endpoint. It
cannot know where the endpoint sends the data next: a gateway on a local address
can send the data to a cloud supplier. Use ``describe_endpoint()`` to show the
user the endpoint before you send the data.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

from . import config_loader
from .config_loader import LLM_CONFIG_ENV, load_user_llm_settings

# These host names are on your machine. An IP literal is examined with
# ipaddress, not with this set. The tool uses these rules only to tell the user
# where the data goes. The tool does not block remote endpoints.
_MACHINE_HOSTS = {"localhost", "0.0.0.0", "host.docker.internal"}

# An IP address in one of these ranges is local. Each other IP address is
# remote. The ranges are given here, and the code does not use
# ipaddress.is_private. The set of is_private is larger (it has, for example,
# the documentation ranges), and it can change with the Python version.
_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(text)
    for text in (
        # Loopback.
        "127.0.0.0/8",
        "::1/128",
        # The private IPv4 ranges of RFC 1918.
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        # Link-local.
        "169.254.0.0/16",
        "fe80::/10",
        # IPv6 unique local addresses.
        "fc00::/7",
    )
)


class LLMError(RuntimeError):
    """The endpoint did not answer, or its answer is not usable."""


@dataclass(frozen=True)
class LLMConfig:
    """
    All the settings for one endpoint.

    The api_key is optional. Most local servers do not need a key.
    """

    base_url: str
    model: str
    api_key: Optional[str] = None
    max_tokens: int = 4000
    temperature: float = 0.0
    timeout_seconds: int = 300
    # These two prices are optional. The tool uses them only to estimate cost.
    # None means the price is not known. That is correct for a local model,
    # because a local model is free.
    input_per_mtok: Optional[float] = None
    output_per_mtok: Optional[float] = None

    @property
    def host(self) -> str:
        return urllib.parse.urlparse(self.base_url).hostname or ""

    def _ip(self) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """
        Give the host as an IP address. Give None if the host is a name.

        An IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) goes to the IPv4
        address a.b.c.d. Thus is_loopback and is_local judge it by its IPv4
        address. Not each supported Python version does this itself.
        """
        try:
            ip = ipaddress.ip_address(self.host)
        except ValueError:
            return None
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip

    @property
    def is_loopback(self) -> bool:
        """
        Return True if the endpoint is on this machine.

        ARRI knows only the address. It does not know where the server on
        this machine sends the data next.
        """
        if self.host.lower() in _MACHINE_HOSTS:
            return True
        ip = self._ip()
        return ip is not None and ip.is_loopback

    @property
    def is_local(self) -> bool:
        """
        Return True if the address of the endpoint is a local address.

        The host is local when it is a name in _MACHINE_HOSTS, or an IP
        address in a range of _LOCAL_NETWORKS. Each other IP address and
        each other host name is remote. A host name is never local only
        because it starts with digits, for example 10.example.com. The rule
        makes no DNS lookup.

        The rule judges the address only. It cannot know who operates the
        server. A wrong "remote" gives the user one more question. A wrong
        "local" hides a note and a question. Thus the rule prefers "remote".
        """
        if self.host.lower() in _MACHINE_HOSTS:
            return True
        ip = self._ip()
        return ip is not None and any(ip in network for network in _LOCAL_NETWORKS)

    def describe_endpoint(self) -> str:
        """
        Give one line that tells where the data goes.

        Show this line before the first request. The user must know if the RBAC
        data goes out of the machine.
        """
        # "local address" tells only the type of the address. ARRI does not
        # know where the endpoint sends the data next.
        location = "local address" if self.is_local else "remote"
        return f"{self.model} via {self.base_url} ({location})"


def configured_base_url(file_defaults: dict[str, Any], env: dict[str, str]) -> str:
    """
    Return the endpoint that the configuration gives, or "" if none.

    LLM_BASE_URL in the environment comes first. Then base_url in the
    configuration file. resolve_config uses this function also. Thus the
    "no model" check and the real configuration agree.
    """
    return str(env.get("LLM_BASE_URL") or file_defaults.get("base_url") or "").strip()


def operator_base_url(file_defaults: dict[str, Any], env: dict[str, str]) -> str:
    """
    Return the endpoint that the operator set, or "" if none.

    This is the rule for a caller that has no user to ask: the MCP server and
    the model run tool. One of these must be true:
    - LLM_BASE_URL is set and is not empty.
    - ARRI_LLM_CONFIG names a file, and that file has a base_url.
    - ARRI_LLM_CONFIG is not set, and the user model settings file
      (<state dir>/llm.json, which the GUI writes) has a base_url.
    A base_url in the packaged config/llm.json does not count. The packaged
    file gives no endpoint.
    """
    from_env = str(env.get("LLM_BASE_URL") or "").strip()
    if from_env:
        return from_env
    if str(env.get(LLM_CONFIG_ENV) or "").strip():
        return str(file_defaults.get("base_url") or "").strip()
    try:
        user_url = load_user_llm_settings().get("base_url")
    except (OSError, ValueError):
        # load_llm_defaults reads the same file and gives this error first.
        return ""
    if not isinstance(user_url, str):
        return ""
    return user_url.strip()


def missing_settings(file_defaults: dict[str, Any], env: dict[str, str]) -> list[str]:
    """
    Return the names of the settings that are missing, in this order:
    LLM_BASE_URL, LLM_MODEL, LLM_API_KEY.

    - LLM_BASE_URL is missing when configured_base_url gives "".
    - LLM_MODEL is missing when the environment and the configuration file
      both give no model name.
    - LLM_API_KEY is missing only when an endpoint is set, that endpoint is
      not local (the rule of LLMConfig.is_local), and the environment gives
      no key. An endpoint text that is not a correct URL is not local. An
      endpoint that has an @ outside its host part is not local.

    The function does not raise for any text in the settings. It makes no
    network request. The result has only names, never the value of the key.
    """
    missing: list[str] = []
    base_url = configured_base_url(file_defaults, env)
    if not base_url:
        missing.append("LLM_BASE_URL")
    if not (str(env.get("LLM_MODEL") or "").strip() or str(file_defaults.get("model") or "").strip()):
        missing.append("LLM_MODEL")
    if base_url and not str(env.get("LLM_API_KEY") or "").strip():
        shown = without_user_info(base_url)
        try:
            local = "@" not in shown and LLMConfig(base_url=shown, model="").is_local
        except ValueError:
            # urllib cannot read the text as a URL.
            local = False
        if not local:
            missing.append("LLM_API_KEY")
    return missing


def without_user_info(url: str) -> str:
    """
    Remove the user-info part (``user:password@``) from an endpoint URL.

    ARRI sends only one credential, the API key from LLM_API_KEY. A user name
    or a password in the URL is not sent. If the part stayed in the URL, it
    could go into a message, and the request would use it as a part of the
    host name. A URL without that part comes back with no change.
    """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    if "@" not in parts.netloc:
        return url
    return urllib.parse.urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))


def _has_space_or_control(text: str) -> bool:
    """Tell if text has a white-space character or a control character."""
    return any(ch.isspace() or unicodedata.category(ch) == "Cc" for ch in text)


def endpoint_for_message(url: str) -> str:
    """
    Give the endpoint URL in the form for a short message, or "".

    The result has the scheme, the host, the port and the path only. The
    user-info part, the query part and the fragment are removed, because
    they can hold a password or a key. The result is "" when the text is
    not safe to show: it has an @ outside its host part, a white-space
    character or a control character, or it is not an http or https URL
    with a host that urllib can read. The function does not raise.
    """
    shown = without_user_info(url)
    if "@" in shown or _has_space_or_control(shown):
        return ""
    if not shown.lower().startswith(("http://", "https://")):
        return ""
    try:
        parts = urllib.parse.urlsplit(shown)
        # The read of a port that is not a number raises ValueError.
        _ = parts.port
        if not parts.hostname:
            return ""
        return urllib.parse.urlunsplit(parts._replace(query="", fragment=""))
    except ValueError:
        return ""


def endpoint_origin(url: str) -> str:
    """
    Give the origin of an endpoint URL: ``scheme://host[:port]``, or "".

    The scheme and the host are in lower case. The default port (80 for
    http, 443 for https) is removed. The user-info part, the path, the query
    and the fragment are not in the origin. An IPv6 host keeps its brackets.
    The result is "" when the text is not an http or https URL with a host
    that urllib can read. The function does not raise.

    The GUI binds the saved API key to this origin (CR-14 K3).
    """
    if not isinstance(url, str):
        return ""
    try:
        parts = urllib.parse.urlsplit(without_user_info(url.strip()))
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if scheme not in ("http", "https") or not host or "@" in host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    if port is None or (scheme, port) in (("http", 80), ("https", 443)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


# The limits of the model list request (CR-14 K2).
MODELS_TIMEOUT_SECONDS = 10
MODELS_MAX_BYTES = 1024 * 1024
# The total time for the whole request and reply of the model list (K13).
# list_models() reads this value at each call.
_LIST_MODELS_DEADLINE = 15.0
# A model id with a character of these Unicode categories is dropped (K14):
# control, format (for example U+202E, U+200B), line and paragraph separator.
_BAD_ID_CATEGORIES = frozenset(("Cc", "Cf", "Zl", "Zp"))
_MAX_MODELS = 500
_MAX_MODEL_ID_LENGTH = 200


def _models_url(base_url: str) -> str:
    """Give the URL of the model list: the path of base_url plus /models."""
    parts = urllib.parse.urlsplit(base_url)
    return urllib.parse.urlunsplit(parts._replace(path=parts.path.rstrip("/") + "/models", fragment=""))


def _fetch_models(request: urllib.request.Request, local: bool, deadline: float) -> bytes:
    """
    Send the model list request and read the reply, in at most deadline
    seconds in all (K13). Give the reply bytes, at most MODELS_MAX_BYTES + 1.

    The socket time-out applies to each read only. A server that sends one
    byte at a time can make the headers or the body slow without a time-out.
    Thus a worker thread does the request, and this function waits for it
    only until the deadline. At the deadline it raises TimeoutError. The
    worker also stops between two reads of the body after the deadline. The
    worker is a daemon thread, and it holds no key in a value that comes back.
    """
    end = time.monotonic() + deadline
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            timeout = max(0.1, min(MODELS_TIMEOUT_SECONDS, deadline))
            chunks: list[bytes] = []
            total = 0
            with _open_no_redirect(request, timeout, local) as response:
                while total <= MODELS_MAX_BYTES:
                    if time.monotonic() > end:
                        raise TimeoutError("the deadline of the model list passed")
                    chunk = response.read(min(65536, MODELS_MAX_BYTES + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
            box["raw"] = b"".join(chunks)
        except BaseException as exc:  # noqa: BLE001  (the caller raises it)
            box["error"] = exc

    worker = threading.Thread(target=work, name="arri-list-models", daemon=True)
    worker.start()
    worker.join(max(0.0, end - time.monotonic()))
    if worker.is_alive():
        raise TimeoutError("the deadline of the model list passed")
    if "error" in box:
        raise box["error"]
    return box.get("raw", b"")


def list_models(base_url: str, api_key: Optional[str] = None) -> list[str]:
    """
    Get the model names of an OpenAI-compatible endpoint (GET /models).

    base_url must be a usable endpoint URL (see usable_base_url). The
    function sends one GET request through _open_no_redirect, with a time-out
    of MODELS_TIMEOUT_SECONDS for each read and a total deadline of
    _LIST_MODELS_DEADLINE for the request and the reply (K13). A redirect is
    an error and is not followed.
    It reads at most MODELS_MAX_BYTES of the reply. It sends the
    Authorization header only when api_key is given. It sends no RBAC data.

    The result is the sorted list of the model ids, with no duplicates and
    at most _MAX_MODELS items. An id is kept only when it is text of 1 to
    _MAX_MODEL_ID_LENGTH characters with no character of the categories in
    _BAD_ID_CATEGORIES (K14).

    A failure raises LLMError. The message shows the endpoint only in the
    form of endpoint_for_message. It does not show the body of the reply,
    because the body can repeat the key.
    """
    shown = endpoint_for_message(base_url) or "The AI model endpoint"
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(_models_url(base_url), headers=headers, method="GET")
    local = LLMConfig(base_url=base_url, model="").is_local
    deadline = float(_LIST_MODELS_DEADLINE)
    try:
        raw = _fetch_models(request, local, deadline)
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:  # noqa: BLE001  (the close is only a clean-up)
            pass
        if 300 <= code < 400:
            raise LLMError(
                f"{shown} answered the model list request with a redirect (HTTP {code}). "
                "ARRI does not follow redirects."
            ) from None
        if code in (401, 403):
            raise LLMError(f"{shown} refused the model list request (HTTP {code}). The endpoint can need an API key.") from None
        raise LLMError(f"{shown} gave the answer HTTP {code} to the model list request.") from None
    except urllib.error.URLError as exc:
        reason = exc.reason if isinstance(exc.reason, str) else type(exc.reason).__name__
        raise LLMError(
            f"ARRI cannot connect to {shown} ({reason}). Make sure that the server operates and that the port is correct."
        ) from None
    except TimeoutError:
        raise LLMError(f"{shown} did not send the model list in {deadline:g} seconds.") from None
    except (http.client.HTTPException, OSError) as exc:
        raise LLMError(f"The connection to {shown} failed ({type(exc).__name__}).") from None

    if len(raw) > MODELS_MAX_BYTES:
        raise LLMError(f"The model list of {shown} is larger than 1 MiB. ARRI does not read it.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise LLMError(f"{shown} sent a model list that is not JSON.") from None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, list):
        raise LLMError(f"{shown} sent a model list with no 'data' list. The endpoint is possibly not OpenAI-compatible.")
    found: set[str] = set()
    for item in data:
        name = item.get("id") if isinstance(item, dict) else None
        if not isinstance(name, str) or not 1 <= len(name) <= _MAX_MODEL_ID_LENGTH:
            continue
        if any(unicodedata.category(ch) in _BAD_ID_CATEGORIES for ch in name):
            continue
        found.add(name)
    if not found:
        raise LLMError(f"{shown} sent no model names.")
    return sorted(found)[:_MAX_MODELS]


def _config_number(
    values: dict[str, Any],
    key: str,
    default: Any,
    kind: type,
    lowest: float,
    where: str = "the AI model configuration",
) -> Any:
    """
    Read one number of the model configuration. Raise LLMError for a bad
    value, with a message that names the key.

    A text of digits is accepted, as before. true and false are not numbers
    here.
    """
    value = values.get(key, default)
    if value is None and default is None:
        return None
    try:
        if isinstance(value, bool):
            raise ValueError(value)
        number = kind(value)
        if not math.isfinite(number) or number < lowest:
            raise ValueError(value)
    except (TypeError, ValueError, OverflowError):
        shown = repr(value) if len(repr(value)) <= 40 else f"{repr(value)[:37]}..."
        name = "whole number" if kind is int else "number"
        raise LLMError(
            f"The value of '{key}' in {where} must be a {name} that is "
            f"{lowest} or more. It is {shown}."
        ) from None
    return number


def usable_base_url(file_defaults: dict[str, Any], env: dict[str, str]) -> str:
    """
    Return the endpoint URL in the form that the client uses, or "" when no
    endpoint is set. Raise LLMError when an endpoint is set and is not
    usable.

    resolve_config uses this function. The note at the start of a scan uses
    it also. Thus the two give the same error for the same endpoint, with
    or without a model. The function examines the type of the value before
    it makes a text from it. The rules are in the docstring of
    resolve_config. The messages show no part of the endpoint.
    """
    where_url = "The endpoint URL (LLM_BASE_URL, or base_url in the AI model configuration)"
    if not isinstance(env.get("LLM_BASE_URL") or file_defaults.get("base_url") or "", str):
        raise LLMError(
            "The value of 'base_url' in the AI model configuration must be text. "
            "Set LLM_BASE_URL, or correct base_url in the file that "
            "ARRI_LLM_CONFIG names."
        )
    base_url = configured_base_url(file_defaults, env)
    if not base_url:
        return ""
    if _has_space_or_control(base_url):
        raise LLMError(
            f"{where_url} has a white-space character or a control character. "
            "Remove that character. This message does not show the URL."
        )
    base_url = without_user_info(base_url)

    if "@" in base_url:
        raise LLMError(
            "The endpoint URL (LLM_BASE_URL, or base_url in the AI model "
            "configuration) has an @ outside its host part. A password in the "
            "URL is not used and must be removed: ARRI sends only the key from "
            "LLM_API_KEY. If a part of the path needs an @, write it as %40. "
            "This message does not show the URL, because it can hold a password."
        )
    if not base_url.lower().startswith(("http://", "https://")):
        raise LLMError(
            f"{where_url} must start with http:// or https://. For example, "
            "use http://localhost:11434/v1 for Ollama. This message does not "
            "show the URL."
        )
    try:
        parts = urllib.parse.urlsplit(base_url)
        # The read of a port that is not a number raises ValueError.
        _ = parts.port
        readable = bool(parts.hostname)
    except ValueError:
        readable = False
    if not readable:
        raise LLMError(
            f"{where_url} is not a correct URL. It has no host, or a part of "
            "it cannot be read. For example, use http://localhost:11434/v1 "
            "for Ollama. This message does not show the URL."
        )
    return base_url


def resolve_config(
    file_defaults: dict[str, Any],
    env: dict[str, str],
    model_override: Optional[str] = None,
) -> LLMConfig:
    """
    Make an LLMConfig from the configuration file, the environment and an
    optional model name.

    The order of precedence is: the file first, then the environment, then the
    model_override argument.

    The tool reads the API key only from the environment. It does not read the
    key from the configuration file. Thus a key cannot go into a file that git
    controls.

    A user-info part in the endpoint URL (``user:password@``) is removed. See
    without_user_info. A value that is not usable raises LLMError, and the
    message names the key. No other error type comes from an endpoint or a
    model that is not usable. These are not usable:
    - A base_url or a model in the configuration file that is not text.
    - An endpoint that has a white-space character or a control character.
    - An endpoint that does not start with ``http://`` or ``https://``.
    - An endpoint that has no host, or that urllib cannot read.
    The messages for the endpoint show no part of the endpoint.

    A URL that still has the character ``@`` after that removal is not
    usable. Python reads a password with ``#``, ``/`` or ``?`` as a part of
    the host name and of the path. Then without_user_info finds no user-info
    part, and the password would stay in the URL. The message for such a URL
    shows no part of the URL. A percent-encoded ``%40`` is not that
    character.

    The endpoint is examined first (see usable_base_url). Thus an endpoint
    that is not usable gives its error also when no model is set.
    """
    base_url = usable_base_url(file_defaults, env)
    if not base_url:
        raise LLMError(
            "No LLM endpoint is configured. Set LLM_BASE_URL, or add base_url to "
            "the file that ARRI_LLM_CONFIG names. For example, use "
            "https://openrouter.ai/api/v1 for OpenRouter, or "
            "http://localhost:11434/v1 for Ollama."
        )
    model = model_override or env.get("LLM_MODEL") or file_defaults.get("model") or ""
    if not isinstance(model, str):
        raise LLMError(
            "The value of 'model' in the AI model configuration must be text. "
            "Set LLM_MODEL, or correct model in the file that ARRI_LLM_CONFIG names."
        )
    model = model.strip()
    if not model:
        raise LLMError(
            "No model is configured. Set LLM_MODEL, or add model to the file "
            "that ARRI_LLM_CONFIG names."
        )

    all_prices = file_defaults.get("pricing") or {}
    if not isinstance(all_prices, dict):
        raise LLMError("The value of 'pricing' in the AI model configuration must be a JSON object.")
    pricing = all_prices.get(model) or {}
    if not isinstance(pricing, dict):
        raise LLMError(
            f"The value of 'pricing' for the model '{model}' in the AI model "
            "configuration must be a JSON object."
        )
    price_place = f"'pricing' for the model '{model}' in the AI model configuration"

    return LLMConfig(
        base_url=base_url.rstrip("/"),
        model=model,
        api_key=(env.get("LLM_API_KEY") or "").strip() or None,
        max_tokens=_config_number(file_defaults, "max_tokens", 4000, int, 1),
        temperature=_config_number(file_defaults, "temperature", 0.0, float, 0),
        timeout_seconds=_config_number(file_defaults, "timeout_seconds", 300, int, 1),
        input_per_mtok=_config_number(pricing, "input_per_mtok", None, float, 0, price_place),
        output_per_mtok=_config_number(pricing, "output_per_mtok", None, float, 0, price_place),
    )


def complete_json_with_usage(
    cfg: LLMConfig,
    system_prompt: str,
    user_content: str,
) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
    """
    Ask the model for a JSON object. Return (the object, the usage object).

    The usage object is the "usage" value of the reply, with no change. An
    OpenAI-compatible endpoint puts the token counts there. It is None when
    the endpoint sends no usage object.

    The request contains ``response_format``. Some endpoints obey this field and
    make only correct JSON. Other endpoints ignore the field. Thus the function
    always examines the answer with care, because a model can put the JSON in
    prose or in a markdown block.

    If the request fails, or if the answer is not JSON, the function raises
    LLMError with a message that tells the user what to do. A reply of the
    wrong shape also raises LLMError. No other error type comes from a bad
    reply.
    """
    body = {
        "model": cfg.model,
        "max_tokens": cfg.max_tokens,
        "temperature": cfg.temperature,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
        "response_format": {"type": "json_object"},
    }
    # A thinking model of Ollama can use all max_tokens on its thinking.
    # Thus ARRI turns thinking off for the packaged Ollama endpoint. Other
    # servers can refuse this key, so they do not get it.
    if _is_ollama_preset(cfg.base_url):
        body["reasoning_effort"] = "none"

    reply = _post_chat(cfg, body)
    text = _extract_message_text(reply, cfg)
    # _extract_message_text accepts only a JSON object with a list of choices
    # that starts with an object. Thus these lookups are safe.
    finish = reply["choices"][0].get("finish_reason")
    data = _parse_json_reply(text, finish, cfg.max_tokens)
    usage = reply.get("usage")
    return data, usage if isinstance(usage, dict) else None


def complete_json(
    cfg: LLMConfig,
    system_prompt: str,
    user_content: str,
) -> dict[str, Any]:
    """
    Ask the model for a JSON object. Return the object.

    This is complete_json_with_usage without the usage object. The request
    and the errors are the same.
    """
    return complete_json_with_usage(cfg, system_prompt, user_content)[0]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Refuse each redirect of the AI endpoint.

    The standard handler makes a second request to the new address. For a
    POST that gets 301, 302 or 303, it sends a GET with the same headers.
    Thus the API key would go to an address that the user did not
    configure. This handler makes no second request. urllib then raises
    HTTPError with the status code of the redirect.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _open_no_redirect(request: urllib.request.Request, timeout: float, local: bool) -> Any:
    """
    Open the request with an opener that follows no redirect.

    The opener is a new object for each request. It is not installed as
    the global opener. Thus urllib.request.urlopen in other modules does
    not change. The opener has the standard handlers of urllib, with these
    changes:
    - _NoRedirectHandler replaces the redirect handler. This applies to a
      local and to a remote endpoint.
    - For a local endpoint (local is True), ProxyHandler({}) replaces the
      standard proxy handler. The opener then uses no proxy. It reads no
      proxy variable and no proxy setting of the system. It connects
      directly to the host of the endpoint.
    - For a remote endpoint, the opener keeps the standard proxy handler.
      urllib then obeys the proxy variables, no_proxy, and on macOS and
      Windows the proxy settings of the system.
    """
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if local:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def _redirect_error(url: str, exc: urllib.error.HTTPError) -> LLMError:
    """
    Make the error for a 3xx answer of the endpoint.

    The text does not show the body of the answer, because the body can
    repeat the new address with a password or a key in it. The new address
    is shown only in the form of endpoint_for_message.
    """
    fix = (
        "Set the final URL of the endpoint: LLM_BASE_URL, or base_url in the "
        "file that ARRI_LLM_CONFIG names."
    )
    if exc.code not in (301, 302, 303, 307, 308):
        return LLMError(
            f"{url} gave the answer HTTP {exc.code}. ARRI cannot use this answer, "
            f"and it makes no second request. {fix}"
        )
    try:
        location = exc.headers.get("Location") or ""
    except AttributeError:
        location = ""
    shown = endpoint_for_message(location)
    target = f" to {shown}" if shown else ""
    return LLMError(
        f"{url} answered with a redirect (HTTP {exc.code}){target}. ARRI does not "
        f"follow redirects, and it sent nothing to the new address. {fix}"
    )


def _is_ollama_preset(base_url: str) -> bool:
    """
    Return True when base_url is the base_url of the packaged "ollama" preset.

    The function compares the two URLs as text, after it removes the trailing
    slash. It reads the presets each time, so a change to the packaged file
    has an effect without a restart. A missing or bad preset gives False.
    """
    try:
        preset = config_loader.packaged_llm_presets().get("ollama")
    except Exception:  # noqa: BLE001 - a bad preset file must not stop the request
        return False
    if not isinstance(preset, dict):
        return False
    preset_url = preset.get("base_url")
    if not isinstance(preset_url, str) or not isinstance(base_url, str):
        return False
    preset_url = preset_url.strip().rstrip("/")
    return bool(preset_url) and base_url.strip().rstrip("/") == preset_url


def _post_chat(cfg: LLMConfig, body: dict[str, Any]) -> Any:
    """
    Send the request to /chat/completions. Return the decoded JSON reply.

    The reply is not examined here. _extract_message_text does that. A
    redirect answer is an error. ARRI makes no request to the new address.
    For a local endpoint (cfg.is_local), the request uses no proxy.
    """
    url = f"{cfg.base_url}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"

    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with _open_no_redirect(request, cfg.timeout_seconds, cfg.is_local) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            error = _redirect_error(url, exc)
            exc.close()
            raise error from exc
        detail = _read_error_body(exc)
        if exc.code in (401, 403):
            raise LLMError(
                f"{cfg.base_url} refused the credential ({exc.code}). "
                "Examine LLM_API_KEY. Most local servers do not need a key."
                + detail
            ) from exc
        if exc.code == 404:
            raise LLMError(
                f"{url} gave the answer 404. The base_url must be the root of the "
                "API and must include the version. For example, use "
                "http://localhost:11434/v1. Do not use only the host name. Do not "
                "include /chat/completions." + detail
            ) from exc
        raise LLMError(f"{url} gave the answer HTTP {exc.code}.{detail}") from exc
    except urllib.error.URLError as exc:
        raise LLMError(
            f"The tool cannot connect to {cfg.base_url} ({exc.reason}). "
            "If this is a local server, make sure that the server operates and "
            "that the port is correct."
        ) from exc
    except TimeoutError as exc:
        raise LLMError(
            f"{cfg.base_url} did not answer in {cfg.timeout_seconds} seconds. "
            "A local model on a small computer can be slow. Increase "
            "timeout_seconds in the file that ARRI_LLM_CONFIG names."
        ) from exc
    except (http.client.HTTPException, OSError) as exc:
        # For example, the server closes the connection before the answer.
        raise LLMError(f"The connection to {cfg.base_url} failed: {exc}") from exc

    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LLMError(
            f"{url} sent an answer that is not JSON. Make sure that base_url is "
            "an OpenAI-compatible API. These are the first 200 characters: "
            + raw[:200].decode("utf-8", errors="replace")
        ) from exc


def _read_error_body(exc: urllib.error.HTTPError) -> str:
    """Get the error text from the endpoint, if the endpoint sends one."""
    try:
        raw = exc.read().decode("utf-8", errors="replace").strip()
    except Exception:
        return ""
    return f" The endpoint says: {raw[:400]}" if raw else ""


def _extract_message_text(payload: dict[str, Any], cfg: LLMConfig) -> str:
    """
    Get the text of the answer from an OpenAI-compatible reply.

    Some models put the text in ``reasoning`` and leave ``content`` empty. Thus
    the function examines ``reasoning`` also, before it raises an error.

    When ``content`` is empty and finish_reason is "length", the model used
    all max_tokens before it gave an answer. Then the function raises
    LLMError and does not use the reasoning text.
    """
    if not isinstance(payload, dict):
        raise LLMError(f"{cfg.base_url} sent JSON that is not an object. It is not an OpenAI-compatible answer.")

    choices = payload.get("choices") or []
    if not choices:
        error = payload.get("error")
        if error:
            message = error.get("message") if isinstance(error, dict) else str(error)
            raise LLMError(f"{cfg.base_url} sent this error: {message}")
        raise LLMError(
            f"{cfg.base_url} sent no choices. Usually this means that the model "
            f"'{cfg.model}' is not available at that endpoint."
        )
    if not isinstance(choices, list) or not isinstance(choices[0], dict):
        raise LLMError(f"{cfg.base_url} sent 'choices' of the wrong shape. It is not an OpenAI-compatible answer.")

    message = choices[0].get("message") or {}
    if not isinstance(message, dict):
        raise LLMError(f"{cfg.base_url} sent a 'message' that is not an object.")

    content = message.get("content")
    if content is not None and not isinstance(content, str):
        raise LLMError(
            f"{cfg.base_url} sent a 'content' that is not text "
            f"({type(content).__name__}). The tool needs the answer as one text."
        )
    text = (content or "").strip()
    finish = choices[0].get("finish_reason")

    if not text and finish == "length":
        # The model stopped at the token limit before it gave an answer. The
        # reasoning text is then only the start of its thinking. Do not use
        # it as the answer.
        raise LLMError(
            f"{cfg.model} used all max_tokens ({cfg.max_tokens}) tokens before it "
            "gave an answer (finish_reason='length'). A thinking model can use all "
            "of them on its thinking. Turn off thinking for the model, or increase "
            "max_tokens in the file that ARRI_LLM_CONFIG names."
        )

    if not text:
        reasoning = message.get("reasoning")
        text = reasoning.strip() if isinstance(reasoning, str) else ""

    if not text:
        raise LLMError(
            f"{cfg.model} sent an empty answer (finish_reason={finish!r}). "
            "If finish_reason is 'length', increase max_tokens in the file "
            "that ARRI_LLM_CONFIG names."
        )

    return text


def _parse_json_reply(
    text: str,
    finish_reason: Any = None,
    max_tokens: Optional[int] = None,
) -> dict[str, Any]:
    """
    Find a JSON object in the answer and return it.

    The function makes three attempts. First it reads the full text. Then it
    reads the content of a ```json block. Then it reads the text between the
    first brace and the last brace. Small models frequently add a sentence or a
    block, and that must not stop the analysis.

    If no attempt gives an object, the error gives finish_reason, the first
    300 characters and the last 200 characters of the answer. When
    finish_reason is "length", the answer stopped at max_tokens, and the error
    says that the JSON is not complete.
    """
    candidates = [text]

    fence_start = text.find("```")
    if fence_start != -1:
        after = text[fence_start + 3 :]
        if after.lower().startswith("json"):
            after = after[4:]
        fence_end = after.find("```")
        if fence_end != -1:
            candidates.append(after[:fence_end])

    first, last = text.find("{"), text.rfind("}")
    if first != -1 and last > first:
        candidates.append(text[first : last + 1])

    for candidate in candidates:
        candidate = candidate.strip()
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed

    if len(text) <= 300:
        shown = f"This is the answer:\n{text}\n"
    else:
        shown = (
            f"These are the first 300 characters of the answer:\n{text[:300]}\n"
            f"These are the last 200 characters of the answer:\n{text[-200:]}\n"
        )
    if finish_reason == "length":
        limit = f" ({max_tokens} tokens)" if max_tokens is not None else ""
        advice = (
            f"The answer stopped at the token limit, max_tokens{limit}. Thus the "
            "JSON is not complete. Increase max_tokens in the file that "
            "ARRI_LLM_CONFIG names. If the model is a thinking model, turn off "
            "thinking for the model."
        )
    else:
        advice = (
            "Small models sometimes do not obey the JSON instruction. Use a larger "
            "model, or use an endpoint that can make only correct JSON."
        )
    raise LLMError(
        f"The model did not send correct JSON (finish_reason={finish_reason!r}). "
        f"{shown}{advice}"
    )


def estimate_tokens(text: str) -> int:
    """
    Estimate the number of tokens. Use four characters for one token.

    This value is approximate. The tool uses it to show the size of a request to
    the user. Do not use this value to calculate a bill.
    """
    return max(1, len(text) // 4)


def estimate_cost_usd(
    cfg: LLMConfig,
    input_tokens: int,
    output_tokens: int,
) -> Optional[float]:
    """
    Estimate the cost in US dollars. Return None if the price is not known.

    None is the correct result for a local model, because a local model is free.
    None is also correct for an endpoint that has no price in the configuration.
    The caller must accept None. The caller must not show a false cost of $0.00.
    """
    if cfg.input_per_mtok is None or cfg.output_per_mtok is None:
        return None
    return (
        input_tokens / 1_000_000 * cfg.input_per_mtok
        + output_tokens / 1_000_000 * cfg.output_per_mtok
    )
