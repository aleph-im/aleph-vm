import asyncio
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import AsyncMock

import aiohttp
import pytest

from aleph.vm.agent import payment
from aleph.vm.agent.payment import (
    BalanceUnavailableError,
    fetch_balance_of_address,
    fetch_credit_balance_of_address,
    get_address_balance,
)
from aleph.vm.conf import settings


@pytest.fixture()
def mock_get_address_balance(mocker):
    # http://51.159.106.166:4024/api/v0/addresses/0x5f78199cd833c1dc1735bee4a7416caaE58Facca/balance
    fake = {
        "address": "0x555559cd833c1dc1735bee4a7416caaE58Facca",
        "balance": 57000.0,
        "details": {"AVAX": 3000.0, "BASE": 52000.0, "ETH": 2000.0},
        "locked_amount": 4010.008710650127,
        "credit_balance": 10000,
    }
    mocker.patch("aleph.vm.agent.payment.get_address_balance", return_value=fake)

    return fake


@pytest.fixture(autouse=True)
def _clear_balance_cache():
    payment._balance_cache.clear()
    yield
    payment._balance_cache.clear()


@pytest.mark.asyncio
async def test_fetch_balance_of_address(mocker, mock_get_address_balance):
    """ """
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    balance = await fetch_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca")
    assert balance == Decimal("57000")


@pytest.mark.asyncio
async def test_fetch_credit_balance_of_address(mocker, mock_get_address_balance):
    """ """
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    balance = await fetch_credit_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca")
    assert balance == Decimal("10000.0")


@pytest.mark.asyncio
async def test_fetch_credit_balance_of_address_empty_response(mocker):
    """An empty body is unknown, not a zero balance."""
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    mocker.patch("aleph.vm.agent.payment.get_address_balance", return_value={})

    with pytest.raises(BalanceUnavailableError, match="credit_balance"):
        await fetch_credit_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca")


@pytest.mark.asyncio
async def test_fetch_balance_of_address_empty_response(mocker):
    """An empty body is unknown, not a zero balance."""
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    mocker.patch("aleph.vm.agent.payment.get_address_balance", return_value={})

    with pytest.raises(BalanceUnavailableError, match="balance"):
        await fetch_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"balance": []},
        {"balance": {}},
        {"balance": True},
        {"balance": "not-a-number"},
        {"balance": None},
        {"credit_balance": 0},
    ],
)
async def test_invalid_or_missing_balance_is_never_zero(mocker, payload):
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    mocker.patch("aleph.vm.agent.payment.get_address_balance", return_value=payload)

    with pytest.raises(BalanceUnavailableError):
        await fetch_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca")


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [Decimal("NaN"), Decimal("Infinity"), "NaN", "Infinity"])
async def test_non_finite_balance_is_refused(mocker, value):
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    mocker.patch("aleph.vm.agent.payment.get_address_balance", return_value={"balance": value})

    with pytest.raises(BalanceUnavailableError):
        await fetch_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca")


@pytest.mark.asyncio
async def test_zero_and_numeric_strings_remain_valid_balances(mocker):
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    mocker.patch("aleph.vm.agent.payment.get_address_balance", return_value={"balance": "0", "credit_balance": 0})

    assert await fetch_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca") == Decimal(0)
    assert await fetch_credit_balance_of_address("0x555559cd833c1dc1735bee4a7416caaE58Facca") == Decimal(0)


@pytest.mark.asyncio
async def test_get_address_balance_404_raises_and_is_not_cached(mocker):
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    session = SimpleNamespace(get=AsyncMock(return_value=SimpleNamespace(status=404)))
    mocker.patch("aleph.vm.agent.payment.get_session", return_value=session)

    with pytest.raises(BalanceUnavailableError, match="404"):
        await get_address_balance("0x555559cd833c1dc1735bee4a7416caaE58Facca")

    with pytest.raises(BalanceUnavailableError, match="404"):
        await get_address_balance("0x555559cd833c1dc1735bee4a7416caaE58Facca")

    assert session.get.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "json_value"),
    [
        (200, []),
        (200, "not an object"),
        (200, ValueError("malformed json")),
        (500, aiohttp.ClientError("server error")),
    ],
)
async def test_get_address_balance_bad_response_raises_without_caching(mocker, status, json_value):
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")

    def raise_for_status():
        if isinstance(json_value, aiohttp.ClientError):
            raise json_value

    async def json():
        if isinstance(json_value, Exception):
            raise json_value
        return json_value

    response = SimpleNamespace(
        status=status,
        raise_for_status=raise_for_status,
        json=json,
    )
    session = SimpleNamespace(get=AsyncMock(return_value=response))
    mocker.patch("aleph.vm.agent.payment.get_session", return_value=session)

    with pytest.raises(BalanceUnavailableError):
        await get_address_balance("0x555559cd833c1dc1735bee4a7416caaE58Facca")

    with pytest.raises(BalanceUnavailableError):
        await get_address_balance("0x555559cd833c1dc1735bee4a7416caaE58Facca")

    assert session.get.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [aiohttp.ClientConnectionError("offline"), asyncio.TimeoutError("timed out")],
)
async def test_get_address_balance_network_failure_is_a_balance_error(mocker, error):
    mocker.patch.object(settings, "API_SERVER", "https://fake.aleph.cloud")
    session = SimpleNamespace(get=AsyncMock(side_effect=error))
    mocker.patch("aleph.vm.agent.payment.get_session", return_value=session)

    with pytest.raises(BalanceUnavailableError, match="Could not reach"):
        await get_address_balance("0x555559cd833c1dc1735bee4a7416caaE58Facca")
