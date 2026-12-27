import base64
import json
import time

from lab_signals import BODY_LIMIT
from target import decoys

TRACE_LIMIT = 2800  # The ingress reads all response headers into one proxy buffer.


class ObserveTarget:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.monotonic_ns()
        begin = time.time_ns() // 1000
        consumed = 0
        fully_consumed = False
        captured = bytearray()

        async def receive_observed():
            nonlocal consumed, fully_consumed
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                consumed += len(chunk)
                captured.extend(chunk[:BODY_LIMIT - len(captured)])
                fully_consumed = not message.get("more_body", False)
            return message

        async def send_observed(message):
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                payload = {
                    "representation": "target_asgi",
                    "query_present": bool(scope.get("query_string")),
                    "request_body_read": consumed if fully_consumed else None,
                    "application_begin_us": begin,
                    "application_to_response_us": (time.monotonic_ns() - start) // 1000,
                    "application_revision": scope.get("lab_app_rev"),
                }
                if scope.get("lab_lesson"):
                    payload["lesson"] = scope["lab_lesson"]
                if scope.get("lab_decoy"):
                    payload["decoy"] = scope["lab_decoy"]
                if not fully_consumed and scope["method"] in ("POST", "PUT", "PATCH"):
                    # The page did not read the body. A credential tried against a guessed address is still wanted.
                    while not fully_consumed and len(captured) < BODY_LIMIT:
                        if (await receive_observed())["type"] == "http.disconnect":
                            break
                used = decoys.find_use(scope, bytes(captured)) or scope.get("lab_credential")
                if used:
                    payload["credential"] = used
                encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
                if len(encoded) <= TRACE_LIMIT:
                    message = {**message, "headers": response_headers + [(b"x-lab-trace", encoded)]}
            await send(message)

        await self.app(scope, receive_observed, send_observed)
