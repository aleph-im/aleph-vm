import pytest

from aleph.vm.sevclient import SevClient


@pytest.mark.asyncio
async def test_archive_from_a_previous_run_is_replaced(tmp_path):
    sevctl = tmp_path / "sevctl"
    sevctl.write_text('#!/bin/sh\necho new > "$2"\n')
    sevctl.chmod(0o755)
    archive = tmp_path / "sev" / "platform" / "certs_export.cert"
    archive.parent.mkdir(parents=True)
    archive.write_text("old\n")

    client = SevClient(tmp_path / "sev", sevctl)

    assert (await client.get_certificates()).read_text() == "new\n"
