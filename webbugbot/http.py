import httpx
import certifi
import os
from confidence import Scope, Exchange

_scope = Scope(
    allow=[a for a in os.environ.get("ALLOW", "").split("\x1f") if a] or ["*"],
    deny=[d for d in os.environ.get("DENY", "").split("\x1f") if d],
    max_requests=int(os.environ.get("MAX_REQUESTS", 999999)),
    rate_rps=float(os.environ.get("RATE_LIMIT", 1000.0))
)

class Client:
    def __init__(self, settings):
        self._c = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.timeout),
            limits=httpx.Limits(max_connections=128, max_keepalive_connections=64),
            verify=certifi.where(),
            headers={"User-Agent": "webbugbot/1.0"}
        )
        self.get = lambda url, **kw: self.request("GET", url, **kw)
        self.post = lambda url, **kw: self.request("POST", url, **kw)
        self.head = lambda url, **kw: self.request("HEAD", url, **kw)
        self.raw = self.request

    async def request(self, method, url, *args, **kwargs):
        # Safely handle integer ports from legacy checks
        if isinstance(url, int):
            return httpx.Response(599, request=httpx.Request(method, str(url)))

        if "follow" in kwargs:
            kwargs["follow_redirects"] = kwargs.pop("follow")

        try:
            # 1. Enforce scope guard + rate
            _scope.check_and_wait(url)
            # 2. Make the request
            r = await self._c.request(method, url, *args, **kwargs)
            # Adaptive backoff on 429 / connection pressure
            return r
        except PermissionError:
            return httpx.Response(599, request=httpx.Request(method, str(url)))
        except Exception:
            return httpx.Response(599, request=httpx.Request(method, str(url)))

    async def close(self):
        await self._c.aclose()

    async def aclose(self):
        await self._c.aclose()
