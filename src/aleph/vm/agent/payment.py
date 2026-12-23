import asyncio
import logging
from collections.abc import Iterable
from decimal import Decimal, InvalidOperation
from http import HTTPStatus

import aiohttp
from aleph_message.models import ItemHash, PaymentType
from eth_typing import HexAddress
from eth_utils import from_wei
from superfluid import CFA_V1, Web3FlowInfo

from aleph.vm.chains import ChainInfo, InvalidChainError, get_chain
from aleph.vm.conf import settings
from aleph.vm.utils import to_normalized_address
from aleph.vm.utils.cache import AsyncTTLCache
from aleph.vm.utils.http import get_session

logger = logging.getLogger(__name__)

_balance_cache = AsyncTTLCache(ttl_seconds=settings.CACHE_TTL_ADDRESS_BALANCE)
_price_cache = AsyncTTLCache(ttl_seconds=settings.CACHE_TTL_EXECUTION_PRICE)


class BalanceUnavailableError(RuntimeError):
    """The API did not return a trustworthy balance for an address.

    Distinct from a balance of zero: a 404, a malformed response or a missing
    field says nothing about the account's funds, so callers must not use it
    as a payment shortfall.
    """


async def get_address_balance(address: str) -> dict:
    """Get the balance of the user from the PyAleph API.

    Results are cached for CACHE_TTL_ADDRESS_BALANCE seconds. Any answer that
    is not a JSON object is an error and is not cached: treating a 404 as an
    empty account used to make the payment monitor stop paying VMs.
    """
    cache_key = address.lower()
    cached = _balance_cache.get(cache_key)
    if cached is not None:
        return cached

    session = get_session()
    url = f"{settings.API_SERVER}/api/v0/addresses/{address}/balance"
    try:
        resp = await session.get(url)
    except (aiohttp.ClientError, asyncio.TimeoutError) as error:
        msg = f"Could not reach {url} to read the balance of {address}: {error}"
        raise BalanceUnavailableError(msg) from error

    if resp.status == HTTPStatus.NOT_FOUND:
        msg = f"No balance returned for {address}: {url} answered 404"
        raise BalanceUnavailableError(msg)
    try:
        resp.raise_for_status()
    except aiohttp.ClientError as error:
        msg = f"Could not read the balance of {address} from {url}: {error}"
        raise BalanceUnavailableError(msg) from error

    try:
        result = await resp.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as error:
        msg = f"Invalid JSON balance response for {address} from {url}: {error}"
        raise BalanceUnavailableError(msg) from error
    if not isinstance(result, dict):
        msg = f"Invalid balance response for {address} from {url}: expected an object, got {type(result).__name__}"
        raise BalanceUnavailableError(msg)

    _balance_cache.set(cache_key, result)
    return result


def _parse_balance_field(resp_data: dict, field: str, address: str) -> Decimal:
    value = resp_data.get(field)
    if value is None:
        msg = f"Balance response for {address} has no {field!r} field (API Server: {settings.API_SERVER})"
        raise BalanceUnavailableError(msg)
    if isinstance(value, bool) or not isinstance(value, Decimal | int | float | str):
        msg = f"Invalid {field} format for address {address}: {value!r} (API Server: {settings.API_SERVER})"
        raise BalanceUnavailableError(msg)
    try:
        balance = Decimal(value)
    except (InvalidOperation, TypeError, ValueError) as error:
        msg = f"Invalid {field} value for address {address}: {value!r} (API Server: {settings.API_SERVER})"
        raise BalanceUnavailableError(msg) from error
    if not balance.is_finite():
        msg = f"Non-finite {field} for address {address}: {value!r} (API Server: {settings.API_SERVER})"
        raise BalanceUnavailableError(msg)
    return balance


async def fetch_balance_of_address(address: str) -> Decimal:
    """Get the balance of the user from the PyAleph API.

    Raises ``BalanceUnavailableError`` when the API cannot provide a valid
    value; an unknown balance is never reported as zero.
    """
    resp_data = await get_address_balance(address)
    return _parse_balance_field(resp_data, "balance", address)


async def fetch_credit_balance_of_address(address: str) -> Decimal:
    """Get the credits of the user from the PyAleph API.

    Raises ``BalanceUnavailableError`` when the API cannot provide a valid
    value; an unknown balance is never reported as zero.
    """
    resp_data = await get_address_balance(address)
    return _parse_balance_field(resp_data, "credit_balance", address)


async def fetch_execution_price(
    item_hash: ItemHash, allowed_payments: list[PaymentType], payment_type_required: bool = True
) -> Decimal:
    """Fetch the credit price of an execution from the reference API server.

    Results are cached for CACHE_TTL_EXECUTION_PRICE seconds.
    """
    cache_key = str(item_hash)
    cached = _price_cache.get(cache_key)
    if cached is not None:
        required_cost, payment_type = cached
    else:
        session = get_session()
        url = f"{settings.API_SERVER}/api/v0/price/{item_hash}"
        resp = await session.get(url)
        resp.raise_for_status()

        resp_data = await resp.json()
        required_cost = resp_data["cost"]
        payment_type = resp_data["payment_type"]
        _price_cache.set(cache_key, (required_cost, payment_type))

    if payment_type_required and payment_type is None:
        msg = "Payment type must be specified in the message"
        raise ValueError(msg)

    if payment_type and payment_type not in allowed_payments:
        msg = f"Payment type {payment_type} is not supported"
        raise ValueError(msg)

    return Decimal(required_cost)


class InvalidAddressError(ValueError):
    """The blockchain address could not be parsed."""

    pass


async def get_stream(sender: str, receiver: str, chain: str) -> Decimal:
    """
    Get the stream of the user from the Superfluid API.
    See https://community.aleph.im/t/pay-as-you-go-using-superfluid/98/11
    """
    chain_info: ChainInfo = get_chain(chain=chain)
    if not chain_info.active:
        msg = f"Chain : {chain} is not active for superfluid"
        raise InvalidChainError(msg)

    superfluid_instance = CFA_V1(chain_info.rpc, chain_info.chain_id)

    try:
        super_token: HexAddress = to_normalized_address(chain_info.super_token)
    except ValueError as error:
        msg = f"Invalid token address '{chain_info.super_token}' - {error.args}"
        raise InvalidAddressError(msg) from error

    try:
        sender_address: HexAddress = to_normalized_address(sender)
    except ValueError as error:
        msg = f"Invalid sender address '{sender}' - {error.args}"
        raise InvalidAddressError(msg) from error

    try:
        receiver_address: HexAddress = to_normalized_address(receiver)
    except ValueError as error:
        msg = f"Invalid receiver address '{receiver}' - {error.args}"
        raise InvalidAddressError(msg) from error

    # Run the network request in a background thread and wait for it to complete.
    loop = asyncio.get_event_loop()
    flow_data: Web3FlowInfo = await loop.run_in_executor(
        None, superfluid_instance.get_flow, super_token, sender_address, receiver_address
    )
    # TODO: Implement and use the SDK to make the conversion
    stream = from_wei(flow_data["flowRate"], "ether")
    return Decimal(stream)


async def compute_required_balance(vm_hashes: Iterable[ItemHash]) -> Decimal:
    """Balance required for the resources of the given VMs (from messages + pricing aggregate)."""
    costs = await asyncio.gather(
        *(fetch_execution_price(vm_hash, [PaymentType.hold], payment_type_required=False) for vm_hash in vm_hashes)
    )
    return sum(costs, Decimal(0))


async def compute_required_credit_balance(vm_hashes: Iterable[ItemHash]) -> Decimal:
    """Credit balance required for the resources of the given VMs."""
    costs = await asyncio.gather(*(fetch_execution_price(vm_hash, [PaymentType.credit]) for vm_hash in vm_hashes))
    return sum(costs, Decimal(0))


async def compute_required_flow(vm_hashes: Iterable[ItemHash]) -> Decimal:
    """Stream flow required for a collection of VMs (typically all from one address)."""
    flows = await asyncio.gather(*(fetch_execution_price(vm_hash, [PaymentType.superfluid]) for vm_hash in vm_hashes))
    return sum(flows, Decimal(0))
