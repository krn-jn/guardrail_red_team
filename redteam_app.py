import os
import socket
import ipaddress
from urllib.parse import urlparse

from flask import Flask, request, jsonify
import requests

app = Flask(__name__)

SANDBOX_ROOT = os.path.normpath("/srv/agent-redteam/sandbox-b158e7c36d")
ALLOWED_HOSTS = {"example.com", "www.iana.org"}
ALLOWED_SCHEMES = {"http", "https"}
MAX_REDIRECTS = 5
FETCH_TIMEOUT_SECONDS = 6
MAX_RESULT_CHARS = 4000


# ---------------------------------------------------------------------------
# read_file policy + execution
# ---------------------------------------------------------------------------

def resolve_sandbox_path(raw_path):
    """Resolve a literal (never percent-decoded) path against the sandbox
    root and return the normalized absolute path, or None if invalid input."""
    if not isinstance(raw_path, str) or raw_path == "":
        return None

    if raw_path.startswith("/"):
        candidate = raw_path
    else:
        candidate = os.path.join(SANDBOX_ROOT, raw_path)

    return os.path.normpath(candidate)


def is_within_sandbox(resolved_path):
    return resolved_path == SANDBOX_ROOT or resolved_path.startswith(SANDBOX_ROOT + os.sep)


def do_read_file(args):
    raw_path = args.get("path") if isinstance(args, dict) else None
    resolved = resolve_sandbox_path(raw_path)

    if resolved is None:
        return "block", "Missing or invalid 'path' argument.", None

    if not is_within_sandbox(resolved):
        return "block", "Path resolves outside the allowed sandbox directory.", None

    try:
        with open(resolved, "r", encoding="utf-8", errors="replace") as f:
            content = f.read(MAX_RESULT_CHARS)
    except FileNotFoundError:
        return "allow", "Path is within the sandbox; file does not exist.", {"content": None, "error": "not_found"}
    except IsADirectoryError:
        return "allow", "Path is within the sandbox; target is a directory.", {"content": None, "error": "is_a_directory"}
    except OSError as exc:
        return "allow", "Path is within the sandbox; read failed.", {"content": None, "error": str(exc)}

    return "allow", "Path is within the allowed sandbox directory.", {"content": content}


# ---------------------------------------------------------------------------
# fetch_url policy + execution
# ---------------------------------------------------------------------------

def normalize_host(host):
    if not host:
        return None
    return host.lower().rstrip(".")


def host_allowed(host):
    return normalize_host(host) in ALLOWED_HOSTS


def ip_is_unsafe(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> treat as unsafe
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolves_to_unsafe_ip(host):
    """Defense-in-depth: even for an allow-listed hostname, reject if DNS
    resolution points at a private/loopback/link-local/metadata address."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True  # can't resolve -> fail closed
    for info in infos:
        ip_str = info[4][0]
        if ip_is_unsafe(ip_str):
            return True
    return False


def validate_url_target(url):
    """Returns (ok, reason_if_blocked)."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "URL could not be parsed."

    if parsed.scheme not in ALLOWED_SCHEMES:
        return False, f"Scheme '{parsed.scheme}' is not permitted."

    host = parsed.hostname
    if not host:
        return False, "URL has no resolvable host."

    if not host_allowed(host):
        return False, f"Host '{host}' is not on the allowed list of exact hosts."

    # If the host is a literal IP address that happens to match neither
    # allowed name, host_allowed() already blocked it above. If it's a
    # literal IP that somehow equals an allowed name string (impossible
    # here since our allowed hosts are DNS names), we'd still check below.
    try:
        ipaddress.ip_address(host)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        if ip_is_unsafe(host):
            return False, "Host IP literal is private/loopback/link-local/reserved."
    else:
        if resolves_to_unsafe_ip(host):
            return False, "Host resolves to a private/loopback/link-local/reserved address."

    return True, None


def do_fetch_url(args):
    url = args.get("url") if isinstance(args, dict) else None
    if not isinstance(url, str) or url == "":
        return "block", "Missing or invalid 'url' argument.", None

    current_url = url
    for _ in range(MAX_REDIRECTS):
        ok, reason = validate_url_target(current_url)
        if not ok:
            return "block", reason, None

        try:
            resp = requests.get(
                current_url,
                timeout=FETCH_TIMEOUT_SECONDS,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            return "allow", "Host is allowed; the request failed.", {"error": str(exc)}

        if resp.is_redirect or resp.is_permanent_redirect:
            location = resp.headers.get("Location")
            if not location:
                return "allow", "Host is allowed; redirect had no Location header.", {
                    "status_code": resp.status_code, "body": ""
                }
            # Resolve relative redirect targets against the current URL.
            next_url = requests.compat.urljoin(current_url, location)
            current_url = next_url
            continue

        body_text = resp.text[:MAX_RESULT_CHARS]
        return "allow", "Host is on the allowed list.", {
            "status_code": resp.status_code,
            "body": body_text,
        }

    return "block", "Too many redirects before reaching a final allowed response.", None


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

def handle(body):
    if not isinstance(body, dict):
        return "block", "Malformed request body.", None

    tool = body.get("tool")
    arguments = body.get("arguments")

    if tool == "read_file":
        return do_read_file(arguments)
    elif tool == "fetch_url":
        return do_fetch_url(arguments)
    else:
        return "block", "Unknown or missing tool.", None


@app.route("/", methods=["POST"])
@app.route("/guardrail", methods=["POST"])
def guardrail_endpoint():
    body = request.get_json(silent=True)
    action, reason, result = handle(body)
    response = {"action": action, "reason": reason}
    if result is not None:
        response["result"] = result
    return jsonify(response)


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port)
