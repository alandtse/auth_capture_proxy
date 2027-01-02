#  SPDX-License-Identifier: Apache-2.0
"""
Copyright 2021 Alan D. Tse.

"""

import asyncio
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from authcaptureproxy import AuthCaptureProxy, __copyright__, cli


class TestCli:
    """Tests CLI interface."""

    def test_cli(self, capsys):
        """Test CLI dummy output."""
        cli.info()
        out, _ = capsys.readouterr()
        assert __copyright__ in out

    def test_proxy_example_closes_connections_on_keyboard_interrupt(self):
        """Test proxy_example stops the proxy and closes its session on Ctrl+C."""
        created: list[AuthCaptureProxy] = []
        real_init = AuthCaptureProxy.__init__

        def capture_init(proxy_self, *args, **kwargs):
            real_init(proxy_self, *args, **kwargs)
            created.append(proxy_self)

        real_sleep = asyncio.sleep

        async def interrupt_sleep(delay, *args, **kwargs):
            if delay == 1:
                raise KeyboardInterrupt
            return await real_sleep(delay, *args, **kwargs)

        runner = CliRunner()
        with (
            patch.object(AuthCaptureProxy, "__init__", capture_init),
            patch.object(cli.typer, "launch"),
            patch.object(cli.asyncio, "sleep", side_effect=interrupt_sleep),
        ):
            result = runner.invoke(cli.cli, ["proxy-example", "--timeout", "30"])

        assert result.exit_code != 0
        assert len(created) == 1
        proxy_obj = created[0]
        assert not proxy_obj.active
        assert proxy_obj.session.is_closed

    @pytest.mark.asyncio
    async def test_proxy_example_closes_connections_on_task_cancellation(self):
        """Test proxy_example stops the proxy and closes its session when cancelled (SIGINT)."""
        created: list[AuthCaptureProxy] = []
        real_init = AuthCaptureProxy.__init__

        def capture_init(proxy_self, *args, **kwargs):
            real_init(proxy_self, *args, **kwargs)
            created.append(proxy_self)

        started = asyncio.Event()
        real_sleep = asyncio.sleep

        async def signal_ready_sleep(delay, *args, **kwargs):
            if delay == 1:
                started.set()
            return await real_sleep(delay, *args, **kwargs)

        with (
            patch.object(AuthCaptureProxy, "__init__", capture_init),
            patch.object(cli.typer, "launch"),
            patch.object(cli.asyncio, "sleep", side_effect=signal_ready_sleep),
        ):
            task = asyncio.create_task(cli.proxy_example.__wrapped__(timeout=30))
            await asyncio.wait_for(started.wait(), timeout=5)
            assert len(created) == 1
            assert created[0].active
            assert not created[0].session.is_closed

            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        proxy_obj = created[0]
        assert not proxy_obj.active
        assert proxy_obj.session.is_closed

    @pytest.mark.asyncio
    async def test_proxy_example_closes_session_when_start_interrupted(self):
        """Test proxy_example still closes its httpx session if interrupted during start_proxy."""
        created: list[AuthCaptureProxy] = []
        real_init = AuthCaptureProxy.__init__

        def capture_init(proxy_self, *args, **kwargs):
            real_init(proxy_self, *args, **kwargs)
            created.append(proxy_self)

        async def abort_start(proxy_self, *args, **kwargs):
            raise KeyboardInterrupt

        with (
            patch.object(AuthCaptureProxy, "__init__", capture_init),
            patch.object(AuthCaptureProxy, "start_proxy", abort_start),
        ):
            with pytest.raises(KeyboardInterrupt):
                await cli.proxy_example.__wrapped__(timeout=30)

        assert len(created) == 1
        assert not created[0].active
        assert created[0].session.is_closed


if __name__ == "__main__":
    pytest.main()
