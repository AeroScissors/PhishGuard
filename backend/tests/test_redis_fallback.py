import pytest
import redis

from app import deps
from app.errors import APIError
from app.redis_client import RedisFacade


def test_redis_outage_still_enforces_rate_limit(monkeypatch):
    facade = RedisFacade("redis://localhost:16379/15")
    def unavailable():
        raise redis.ConnectionError("controlled outage")
    monkeypatch.setattr(facade._client, "pipeline", unavailable)
    monkeypatch.setattr(deps, "get_redis", lambda: facade)
    monkeypatch.setattr("app.redis_client.time.time", lambda: 1000.0)
    deps.rate_limit("controlled-qa", 2)
    deps.rate_limit("controlled-qa", 2)
    with pytest.raises(APIError) as error:
        deps.rate_limit("controlled-qa", 2)
    assert error.value.status == 429
