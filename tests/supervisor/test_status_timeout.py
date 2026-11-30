from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import ClientTimeout
from aleph_message.models import ItemHash

from aleph.vm.agent.status import get_json_from_vm


class _ResponseContext:
    def __init__(self, response):
        self._response = response

    async def __aenter__(self):
        return self._response

    async def __aexit__(self, *_args):
        return False


def _session_with(response: MagicMock) -> MagicMock:
    session = MagicMock()
    session.get = MagicMock(return_value=_ResponseContext(response))
    return session


def _response() -> MagicMock:
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = AsyncMock(return_value={"ok": True})
    return response


@pytest.mark.asyncio
async def test_get_json_from_vm_keeps_the_session_timeout_by_default():
    session = _session_with(_response())

    assert await get_json_from_vm(session, ItemHash("a" * 64), "/") == {"ok": True}
    assert session.get.call_args.kwargs == {}


@pytest.mark.asyncio
async def test_get_json_from_vm_passes_an_explicit_timeout():
    timeout = ClientTimeout(total=2)
    session = _session_with(_response())

    assert await get_json_from_vm(session, ItemHash("a" * 64), "/", timeout=timeout) == {"ok": True}
    assert session.get.call_args.kwargs == {"timeout": timeout}
