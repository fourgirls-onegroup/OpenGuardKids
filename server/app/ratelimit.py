import time
from collections import defaultdict, deque
from fastapi import HTTPException, Request

class RateLimiter:
    def __init__(self, n: int, per: int):
        self.n, self.per = n, per
        self.hits: dict[str, deque] = defaultdict(deque)

    def __call__(self, request: Request):
        ip = request.client.host if request.client else "?"
        q, t = self.hits[ip], time.monotonic()
        while q and t - q[0] > self.per:
            q.popleft()
        if len(q) >= self.n:
            raise HTTPException(429, "Quá nhiều yêu cầu, thử lại sau",
                                headers={"Retry-After": str(self.per)})
        q.append(t)

login_limiter = RateLimiter(10, 60)      # 10 lần / 60 giây / IP
register_limiter = RateLimiter(5, 60)


redeem_limiter = RateLimiter(10, 60)
refresh_limiter = RateLimiter(20, 60)
sensitive_limiter = RateLimiter(5, 60)       # thao tác nguy hiểm: tối đa 5 lần/phút/IP