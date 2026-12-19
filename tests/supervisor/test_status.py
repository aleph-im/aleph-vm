import asyncio
import json
import socket
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest
from aleph_message.models import ItemHash

from aleph.vm.agent.status import check_internet
from aleph.vm.agent.views import status_check_host
from aleph.vm.agent.views.host_status import (
    check_dns_ipv4,
    check_dns_ipv6,
    check_host_egress_ipv4,
    check_host_egress_ipv6,
    check_host_http_ipv4,
    check_host_http_ipv6,
    check_http_connectivity_with_fallback,
    check_http_endpoint,
)


@pytest.mark.asyncio
async def test_check_internet_wrong_result_code():
    vm_id = ItemHash("cafecafecafecafecafecafecafecafecafecafecafecafecafecafecafecafe")

    mock_session = Mock()
    mock_session.get = MagicMock()

    mock_session.get.return_value.__aenter__.return_value.json = AsyncMock(
        return_value={"result": 200, "headers": {"Server": "nginx"}}
    )
    assert await check_internet(mock_session, vm_id) is True

    mock_session.get.return_value.__aenter__.return_value.json = AsyncMock(
        return_value={"result": 400, "headers": {"Server": "nginx"}}
    )
    assert await check_internet(mock_session, vm_id) is False


@pytest.mark.asyncio
async def test_fallback_stops_at_first_success():
    """Fallback returns True immediately on first successful URL."""
    calls = []

    async def mock_endpoint(url, socket_family=None, session=None, timeout_seconds=None):
        calls.append(url)
        return url == "http://first.example/"

    with (
        patch("aleph.vm.agent.views.host_status.check_http_endpoint", side_effect=mock_endpoint),
        patch("aleph.vm.agent.views.host_status.aiohttp.ClientSession") as mock_session_cls,
        patch("aleph.vm.agent.views.host_status.aiohttp.TCPConnector"),
    ):
        mock_session_cls.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mock_session_cls.return_value.__aexit__ = AsyncMock(return_value=False)

        urls = ["http://first.example/", "http://second.example/", "http://third.example/"]
        result = await check_http_connectivity_with_fallback(urls, socket.AF_INET)

    assert result is True
    assert calls == ["http://first.example/"]


@pytest.mark.asyncio
async def test_fallback_tries_all_urls_on_failure():
    """Fallback tries every URL before returning False."""
    calls = []

    async def mock_endpoint(url, socket_family=None, session=None, timeout_seconds=None):
        calls.append(url)
        return False

    with (
        patch("aleph.vm.agent.views.host_status.check_http_endpoint", side_effect=mock_endpoint),
        patch("aleph.vm.agent.views.host_status.aiohttp.ClientSession") as mock_session_cls,
        patch("aleph.vm.agent.views.host_status.aiohttp.TCPConnector"),
    ):
        mock_session_cls.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mock_session_cls.return_value.__aexit__ = AsyncMock(return_value=False)

        urls = ["http://a.example/", "http://b.example/", "http://c.example/"]
        result = await check_http_connectivity_with_fallback(urls, socket.AF_INET)

    assert result is False
    assert calls == urls


@pytest.mark.asyncio
async def test_fallback_stops_at_second_url():
    """Fallback stops as soon as a URL succeeds, skipping the rest."""
    calls = []

    async def mock_endpoint(url, socket_family=None, session=None, timeout_seconds=None):
        calls.append(url)
        return url == "http://second.example/"

    with (
        patch("aleph.vm.agent.views.host_status.check_http_endpoint", side_effect=mock_endpoint),
        patch("aleph.vm.agent.views.host_status.aiohttp.ClientSession") as mock_session_cls,
        patch("aleph.vm.agent.views.host_status.aiohttp.TCPConnector"),
    ):
        mock_session_cls.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mock_session_cls.return_value.__aexit__ = AsyncMock(return_value=False)

        urls = ["http://first.example/", "http://second.example/", "http://third.example/"]
        result = await check_http_connectivity_with_fallback(urls, socket.AF_INET)

    assert result is True
    assert calls == ["http://first.example/", "http://second.example/"]


@pytest.mark.asyncio
async def test_check_http_endpoint_returns_false_on_timeout():
    session = MagicMock()
    session.get.return_value.__aenter__ = AsyncMock(side_effect=asyncio.TimeoutError)
    session.get.return_value.__aexit__ = AsyncMock(return_value=False)

    assert await check_http_endpoint("http://first.example/", session=session) is False


@pytest.mark.asyncio
async def test_fallback_shares_deadline_across_urls(monkeypatch):
    """A slow provider consumes only its share of the shared probe budget."""
    monkeypatch.setattr("aleph.vm.agent.views.host_status.CONNECTIVITY_FALLBACK_TIMEOUT_SECONDS", 0.2)
    calls = []
    timeouts = []
    urls = ["http://a.example/", "http://b.example/", "http://c.example/"]

    async def mock_endpoint(url, socket_family=None, session=None, timeout_seconds=None):
        calls.append(url)
        timeouts.append(timeout_seconds)
        await asyncio.sleep(timeout_seconds)
        return False

    with (
        patch("aleph.vm.agent.views.host_status.check_http_endpoint", side_effect=mock_endpoint),
        patch("aleph.vm.agent.views.host_status.aiohttp.ClientSession") as mock_session_cls,
        patch("aleph.vm.agent.views.host_status.aiohttp.TCPConnector"),
    ):
        mock_session_cls.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mock_session_cls.return_value.__aexit__ = AsyncMock(return_value=False)

        result = await asyncio.wait_for(check_http_connectivity_with_fallback(urls, socket.AF_INET), timeout=2.0)

    assert result is False
    assert calls == urls
    assert all(timeout is not None and timeout <= 0.2 for timeout in timeouts)


@pytest.mark.asyncio
async def test_fallback_empty_urls_returns_false():
    with (
        patch("aleph.vm.agent.views.host_status.aiohttp.ClientSession") as mock_session_cls,
        patch("aleph.vm.agent.views.host_status.aiohttp.TCPConnector"),
    ):
        mock_session_cls.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mock_session_cls.return_value.__aexit__ = AsyncMock(return_value=False)

        assert await check_http_connectivity_with_fallback([], socket.AF_INET) is False


@pytest.mark.asyncio
async def test_status_check_host_maps_subcheck_exception_to_false():
    checks = {
        "check_host_egress_ipv4": AsyncMock(side_effect=RuntimeError("boom")),
        "check_dns_ipv4": AsyncMock(return_value=True),
        "check_domain_resolution_ipv4": AsyncMock(return_value=True),
        "check_host_http_ipv4": AsyncMock(return_value=True),
        "check_host_egress_ipv6": AsyncMock(return_value=True),
        "check_dns_ipv6": AsyncMock(return_value=True),
        "check_domain_resolution_ipv6": AsyncMock(return_value=True),
        "check_host_http_ipv6": AsyncMock(return_value=True),
    }
    with patch.multiple("aleph.vm.agent.views", **checks):
        response = await status_check_host(MagicMock())

    result = json.loads(response.body)
    assert response.status == 503
    assert result["ipv4"]["egress"] is False
    assert result["ipv4"]["dns"] is True
    assert result["ipv6"]["egress"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("check", "setting"),
    [
        (check_host_egress_ipv4, "CONNECTIVITY_IPV4_URLS"),
        (check_host_egress_ipv6, "CONNECTIVITY_IPV6_URLS"),
    ],
)
async def test_host_egress_tries_urls_until_one_responds(check, setting):
    """Raw-IP probes fall back to the next provider when one fails."""
    calls = []
    urls = ["https://first.example/", "https://second.example/", "https://third.example/"]

    async def mock_endpoint(url, socket_family=None, session=None, timeout_seconds=None):
        calls.append(url)
        return url == "https://second.example/"

    with (
        patch("aleph.vm.agent.views.host_status.check_http_endpoint", side_effect=mock_endpoint),
        patch("aleph.vm.agent.views.host_status.aiohttp.ClientSession") as mock_session_cls,
        patch("aleph.vm.agent.views.host_status.aiohttp.TCPConnector"),
        patch(f"aleph.vm.agent.views.host_status.settings.{setting}", urls),
    ):
        mock_session_cls.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
        mock_session_cls.return_value.__aexit__ = AsyncMock(return_value=False)

        result = await check()

    assert result is True
    assert calls == ["https://first.example/", "https://second.example/"]


@pytest.mark.asyncio
async def test_check_host_http_ipv4_returns_false_on_timeout():
    """@return_false_on_timeout catches TimeoutError and returns False."""
    with patch(
        "aleph.vm.agent.views.host_status.check_http_connectivity_with_fallback",
        side_effect=TimeoutError,
    ):
        result = await check_host_http_ipv4()
    assert result is False


@pytest.mark.asyncio
async def test_check_host_http_ipv6_returns_false_on_timeout():
    with patch(
        "aleph.vm.agent.views.host_status.check_http_connectivity_with_fallback",
        side_effect=TimeoutError,
    ):
        result = await check_host_http_ipv6()
    assert result is False


@pytest.mark.asyncio
async def test_check_dns_ipv4_passes_on_first_host():
    """The first hostname that resolves an IPv4 address wins; later hosts are not tried."""
    resolve = AsyncMock(side_effect=[("1.1.1.1", "2606:4700:4700::1111")])
    with (
        patch("aleph.vm.agent.views.host_status.settings.CONNECTIVITY_DNS_HOSTNAMES", ["primary", "fallback"]),
        patch("aleph.vm.agent.views.host_status.resolve_dns", resolve),
    ):
        assert await check_dns_ipv4() is True
    assert resolve.await_count == 1  # fallback host not consulted


@pytest.mark.asyncio
async def test_check_dns_ipv4_falls_back_when_first_host_has_no_ipv4():
    """A host that resolves no IPv4 address falls through to the next host."""
    resolve = AsyncMock(side_effect=[(None, "2606:4700:4700::1111"), ("8.8.8.8", None)])
    with (
        patch("aleph.vm.agent.views.host_status.settings.CONNECTIVITY_DNS_HOSTNAMES", ["primary", "fallback"]),
        patch("aleph.vm.agent.views.host_status.resolve_dns", resolve),
    ):
        assert await check_dns_ipv4() is True
    assert resolve.await_count == 2


@pytest.mark.asyncio
async def test_check_dns_ipv4_falls_back_when_first_host_raises():
    """A DNS error on one host does not fail the check; the next host is tried."""
    resolve = AsyncMock(side_effect=[socket.gaierror("boom"), ("8.8.8.8", None)])
    with (
        patch("aleph.vm.agent.views.host_status.settings.CONNECTIVITY_DNS_HOSTNAMES", ["primary", "fallback"]),
        patch("aleph.vm.agent.views.host_status.resolve_dns", resolve),
    ):
        assert await check_dns_ipv4() is True
    assert resolve.await_count == 2


@pytest.mark.asyncio
async def test_check_dns_ipv4_false_when_no_host_resolves():
    """All hosts failing (no address / error) yields False, not an exception."""
    resolve = AsyncMock(side_effect=[(None, None), socket.gaierror("boom")])
    with (
        patch("aleph.vm.agent.views.host_status.settings.CONNECTIVITY_DNS_HOSTNAMES", ["primary", "fallback"]),
        patch("aleph.vm.agent.views.host_status.resolve_dns", resolve),
    ):
        assert await check_dns_ipv4() is False
    assert resolve.await_count == 2


@pytest.mark.asyncio
async def test_check_dns_ipv6_falls_back_to_second_host():
    """IPv6 check uses the same first-success fallback across hosts."""
    resolve = AsyncMock(side_effect=[("1.1.1.1", None), ("8.8.8.8", "2001:4860:4860::8888")])
    with (
        patch("aleph.vm.agent.views.host_status.settings.CONNECTIVITY_DNS_HOSTNAMES", ["primary", "fallback"]),
        patch("aleph.vm.agent.views.host_status.resolve_dns", resolve),
    ):
        assert await check_dns_ipv6() is True
    assert resolve.await_count == 2
