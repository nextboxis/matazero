"""Ollama local vision model client using standard library HTTP."""

from __future__ import annotations
import base64
import ipaddress
import json
import socket
import urllib.request
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional


KNOWN_VISION_MODELS = (
    "llava",
    "moondream",
    "llama3.2-vision",
    "minicpm-v",
    "qwen2-vl",
    "qwen2.5-vl",
    "bakllava",
    "vision",
)

DEFAULT_HOST = "http://localhost:11434"
HEALTH_CHECK_TIMEOUT = 3
TAGS_TIMEOUT = 5
DEFAULT_VISION_MODEL = "llama3.2-vision"
ALLOWED_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_OLLAMA_IMAGE_BYTES = 32 * 1024 * 1024
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks HTTP redirects to prevent SSRF via redirect from local/trusted endpoints."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect to '{newurl}' blocked by SSRF policy",
            headers,
            fp,
        )


class OllamaClient:
    """Zero-dependency local HTTP client for communicating with Ollama on localhost."""

    def __init__(self, host: str = DEFAULT_HOST, timeout: int = 120, allow_remote: bool = False) -> None:
        raw_host = (host or DEFAULT_HOST).strip()
        parsed = urllib.parse.urlparse(raw_host)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Forbidden URL scheme '{parsed.scheme}' for OllamaClient; only http/https allowed.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credentials (username/password) are not permitted in Ollama host URL.")
        if parsed.path not in ("", "/"):
            raise ValueError(f"Non-empty URL path '{parsed.path}' is not permitted in Ollama host URL.")
        if parsed.query or parsed.fragment:
            raise ValueError("Query strings and fragments are not permitted in Ollama host URL.")

        hostname = (parsed.hostname or "").lower()
        if not hostname:
            raise ValueError(f"Invalid Ollama host URL: {host!r}")
        port = parsed.port  # Validates port range if present

        if not allow_remote:
            if hostname not in ALLOWED_LOCAL_HOSTS:
                raise ValueError(
                    f"Remote Ollama host '{hostname}' is blocked by offline OPSEC policy (GR-4.1). "
                    f"Use a loopback address ({', '.join(sorted(ALLOWED_LOCAL_HOSTS))})."
                )
            try:
                addr_infos = socket.getaddrinfo(hostname, port)
                if not addr_infos:
                    raise ValueError(f"Remote Ollama host '{hostname}' did not resolve to any loopback address.")
                for info in addr_infos:
                    addr_str = info[4][0].split("%")[0]
                    ip_obj = ipaddress.ip_address(addr_str)
                    mapped = getattr(ip_obj, "ipv4_mapped", None)
                    if mapped is not None:
                        ip_obj = mapped
                    if not ip_obj.is_loopback:
                        raise ValueError(
                            f"Remote Ollama host '{hostname}' resolved to non-loopback address {addr_str}; blocked by OPSEC policy."
                        )
            except socket.gaierror:
                try:
                    lit_ip = ipaddress.ip_address(hostname)
                    mapped = getattr(lit_ip, "ipv4_mapped", None)
                    if mapped is not None:
                        lit_ip = mapped
                    if not lit_ip.is_loopback:
                        raise ValueError(
                            f"Remote Ollama host '{hostname}' is not a loopback address; blocked by OPSEC policy."
                        )
                except ValueError as exc:
                    raise ValueError(
                        f"Unable to resolve local Ollama host '{hostname}' to a loopback address."
                    ) from exc

        host_part = f"[{hostname}]" if ":" in hostname else hostname
        port_part = f":{port}" if port is not None else ""
        self.host = f"{parsed.scheme}://{host_part}{port_part}"
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def is_available(self) -> bool:
        """Checks if the local Ollama daemon is running."""
        try:
            req = urllib.request.Request(f"{self.host}/api/tags", method="GET")
            with self._opener.open(req, timeout=HEALTH_CHECK_TIMEOUT) as resp:
                return resp.status == 200
        except Exception:
            return False

    def list_models(self) -> List[Dict[str, Any]]:
        """Retrieves list of all locally installed models from Ollama."""
        try:
            req = urllib.request.Request(f"{self.host}/api/tags", method="GET")
            with self._opener.open(req, timeout=TAGS_TIMEOUT) as resp:
                data = json.loads(resp.read(MAX_RESPONSE_BYTES).decode("utf-8"))
                return data.get("models", [])
        except Exception:
            return []

    def list_vision_models(self) -> List[str]:
        """Filters installed models for vision-capable models."""
        models = self.list_models()
        vision_models: List[str] = []
        for m in models:
            name = m.get("name", "").lower()
            if any(vk in name for vk in KNOWN_VISION_MODELS):
                vision_models.append(m.get("name"))
        return vision_models

    def get_default_vision_model(self) -> Optional[str]:
        """Returns the first available local vision model or None."""
        v_models = self.list_vision_models()
        if v_models:
            return v_models[0]
        return None

    def generate(
        self,
        model: str,
        prompt: str,
        image_path_or_bytes: Optional[str | Path | bytes] = None,
        json_format: bool = False,
    ) -> Dict[str, Any]:
        """Sends an inference request to Ollama with optional image payload."""
        images_b64: List[str] = []

        if image_path_or_bytes is not None:
            if isinstance(image_path_or_bytes, (str, Path)):
                try:
                    img_p = Path(image_path_or_bytes)
                    if img_p.stat().st_size > MAX_OLLAMA_IMAGE_BYTES:
                        return {
                            "error": f"Image file exceeds {MAX_OLLAMA_IMAGE_BYTES:,} byte safety limit",
                            "response": "",
                            "done": False,
                        }
                    raw_img = img_p.read_bytes()
                except Exception as e:
                    return {
                        "error": f"Failed to read image file: {e}",
                        "response": "",
                        "done": False,
                    }
            else:
                if len(image_path_or_bytes) > MAX_OLLAMA_IMAGE_BYTES:
                    return {
                        "error": f"Image payload exceeds {MAX_OLLAMA_IMAGE_BYTES:,} byte safety limit",
                        "response": "",
                        "done": False,
                    }
                raw_img = image_path_or_bytes
            b64_str = base64.b64encode(raw_img).decode("ascii")
            images_b64.append(b64_str)

        payload: Dict[str, Any] = {
            "model": model,
            "prompt": prompt,
            "stream": False,
        }
        if images_b64:
            payload["images"] = images_b64
        if json_format:
            payload["format"] = "json"

        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/generate",
            data=data_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                res_json = json.loads(resp.read(MAX_RESPONSE_BYTES).decode("utf-8"))
                return res_json
        except urllib.error.HTTPError as e:
            try:
                error_body = e.read(MAX_RESPONSE_BYTES).decode("utf-8")
            except Exception:
                error_body = str(e)
            return {
                "error": f"Ollama HTTP error {e.code}: {error_body}",
                "response": "",
                "done": False,
            }
        except urllib.error.URLError as e:
            return {
                "error": f"Failed to communicate with Ollama at {self.host}: {e}. Ensure 'ollama serve' is running.",
                "response": "",
                "done": False,
            }
        except Exception as e:
            return {
                "error": str(e),
                "response": "",
                "done": False,
            }
