#!/usr/bin/python3 -OO
import base64
import logging
from pathlib import Path

logging.basicConfig(
    level=logging.DEBUG,
    format="%(relativeCreated)4f |V %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)

logger.debug("Imports starting")

import asyncio
import ctypes
import os
import socket
import subprocess
import sys
import traceback
from collections.abc import AsyncIterable
from dataclasses import dataclass, field
from enum import Enum
from shutil import make_archive
from typing import Any, NewType, cast

import aiohttp
import msgpack

logger.debug("Imports finished")

__version__ = "2.0.0"
ASGIApplication = NewType("ASGIApplication", Any)  # type: ignore

# Give an application that is still running after the host's request timeout
# this much extra time to be woken up and cancelled, rather than leaking a
# task for the rest of the VM's lifetime.
REQUEST_TIMEOUT_GRACE_SECONDS = 5.0


class Encoding(str, Enum):
    plain = "plain"
    zip = "zip"
    squashfs = "squashfs"


class Interface(str, Enum):
    asgi = "asgi"
    executable = "executable"


class ShutdownException(Exception):
    pass


@dataclass
class Volume:
    mount: str
    device: str
    read_only: bool


@dataclass
class ConfigurationPayload:
    input_data: bytes
    interface: Interface
    vm_hash: str
    code: bytes
    encoding: Encoding
    entrypoint: str
    ip: str | None = None
    ipv6: str | None = None
    route: str | None = None
    ipv6_gateway: str | None = None
    dns_servers: list[str] = field(default_factory=list)
    volumes: list[Volume] = field(default_factory=list)
    variables: dict[str, str] | None = None
    authorized_keys: list[str] | None = None


@dataclass
class RunCodePayload:
    scope: dict


# Open a socket to receive instructions from the host
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.bind((socket.VMADDR_CID_ANY, 52))
s.listen()

# Send the host that we are ready
s0 = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s0.connect((2, 52))
s0.sendall(msgpack.dumps({"version": __version__}))
s0.close()

# Configure aleph-client to use the guest API
os.environ["ALEPH_INIT_VERSION"] = __version__
os.environ["ALEPH_API_HOST"] = "http://localhost"
os.environ["ALEPH_API_UNIX_SOCKET"] = "/tmp/socat-socket"
os.environ["ALEPH_REMOTE_CRYPTO_HOST"] = "http://localhost"
os.environ["ALEPH_REMOTE_CRYPTO_UNIX_SOCKET"] = "/tmp/socat-socket"

logger.debug("init1.py is launching")


def setup_hostname(hostname: str):
    os.environ["ALEPH_ADDRESS_TO_USE"] = hostname
    subprocess.run(["hostname", hostname], check=True)


def setup_variables(variables: dict[str, str] | None):
    if variables is None:
        return
    for key, value in variables.items():
        os.environ[key] = value


def setup_network(
    ipv4: str | None,
    ipv6: str | None,
    ipv4_gateway: str | None,
    ipv6_gateway: str | None,
    dns_servers: list[str] | None = None,
):
    """Setup the system with info from the host."""
    dns_servers = dns_servers or []
    if not os.path.exists("/sys/class/net/eth0"):
        logger.error("No network interface eth0")
        return

    # Configure loopback networking
    subprocess.run(["ip", "addr", "add", "127.0.0.1/8", "dev", "lo", "brd", "+", "scope", "host"], check=True)
    subprocess.run(["ip", "addr", "add", "::1/128", "dev", "lo"], check=True)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    # Forward compatibility with future supervisors that pass the mask with the IP.
    if ipv4 and ("/" not in ipv4):
        logger.warning("Not passing the mask with the IP is deprecated and will be unsupported")
        ipv4 = f"{ipv4}/24"

    addresses = [ip for ip in [ipv4, ipv6] if ip]
    gateways = [gateway for gateway in [ipv4_gateway, ipv6_gateway] if gateway]

    for address in addresses:
        subprocess.run(["ip", "addr", "add", address, "dev", "eth0"], check=True)

    # Interface must be up before a route can use it
    if addresses:
        subprocess.run(["ip", "link", "set", "eth0", "up"], check=True)
    else:
        logger.debug("No ip address provided")

    for gateway in gateways:
        subprocess.run(["ip", "route", "add", "default", "via", gateway, "dev", "eth0"], check=True)

    if not gateways:
        logger.debug("No ip gateway provided")

    with open("/etc/resolv.conf", "wb") as resolvconf_fd:
        for server in dns_servers:
            resolvconf_fd.write(f"nameserver {server}\n".encode())


def setup_input_data(input_data: bytes):
    logger.debug("Extracting data")
    if input_data:
        # Unzip in /data
        if not os.path.exists("/opt/input.zip"):
            Path("/opt/input.zip").write_bytes(input_data)
            os.makedirs("/data", exist_ok=True)
            subprocess.run(["unzip", "-q", "/opt/input.zip", "-d", "/data"], check=False)


def setup_authorized_keys(authorized_keys: list[str]) -> None:
    path = Path("/root/.ssh/authorized_keys")
    path.parent.mkdir(exist_ok=True)
    path.write_text("\n".join(key for key in authorized_keys))


def setup_volumes(volumes: list[Volume]):
    for volume in volumes:
        logger.debug(f"Mounting /dev/{volume.device} on {volume.mount}")
        os.makedirs(volume.mount, exist_ok=True)
        if volume.read_only:
            subprocess.run(
                ["mount", "-t", "squashfs", "-o", "ro", f"/dev/{volume.device}", volume.mount],
                check=True,
            )
        else:
            subprocess.run(
                ["mount", "-o", "rw", f"/dev/{volume.device}", volume.mount],
                check=True,
            )

    subprocess.run(["mount"], check=False)


class ASGIProtocolError(RuntimeError):
    """The ASGI application sent a message the runtime cannot handle."""


class LifespanError(RuntimeError):
    """The ASGI application failed or did not complete its lifespan protocol."""


class LifespanManager:
    """Drive one ASGI application's lifespan protocol for the VM's lifetime.

    The ASGI spec expects a single ``lifespan`` invocation per application:
    the server sends ``lifespan.startup`` and waits for ``startup.complete``
    or ``startup.failed``, then later sends ``lifespan.shutdown`` on the same
    invocation. Calling the application repeatedly until startup completes
    turns an app that answers the lifespan scope with HTTP messages into an
    endless log and subprocess loop.
    """

    STARTUP_TIMEOUT = 30
    SHUTDOWN_TIMEOUT = 10

    def __init__(self, application: ASGIApplication):
        self.application = application
        self._startup_sent = False
        self._shutdown_sent = False
        self._startup_done = asyncio.Event()
        self._shutdown_requested = asyncio.Event()
        self._shutdown_done = asyncio.Event()
        self._startup_error: str | None = None
        self._shutdown_error: str | None = None
        self._protocol_error: str | None = None
        self._task: asyncio.Task[None] | None = None

    async def _receive(self) -> dict:
        await asyncio.sleep(0)
        if not self._startup_sent:
            self._startup_sent = True
            return {"type": "lifespan.startup"}
        if not self._shutdown_sent:
            await self._shutdown_requested.wait()
            self._shutdown_sent = True
        return {"type": "lifespan.shutdown"}

    def _fail(self, message: str) -> None:
        if self._protocol_error is None:
            self._protocol_error = message
            logger.warning(message)
        if not self._startup_done.is_set():
            self._startup_error = self._protocol_error
            self._startup_done.set()
        elif not self._shutdown_done.is_set():
            self._shutdown_error = self._protocol_error
            self._shutdown_done.set()

    async def _send(self, message: dict) -> None:
        await asyncio.sleep(0)
        if self._protocol_error is not None:
            raise LifespanError(self._protocol_error)
        message_type = message.get("type") if isinstance(message, dict) else None
        if message_type == "lifespan.startup.complete":
            self._startup_done.set()
        elif message_type == "lifespan.startup.failed":
            self._startup_error = str(message.get("message") or "startup failed")
            self._startup_done.set()
        elif message_type == "lifespan.shutdown.complete":
            self._shutdown_done.set()
        elif message_type == "lifespan.shutdown.failed":
            self._shutdown_error = str(message.get("message") or "shutdown failed")
            self._shutdown_done.set()
        else:
            self._fail(f"Unexpected response to lifespan: {message_type!r}")
            raise LifespanError(self._protocol_error)

    async def _run(self) -> None:
        await self.application(
            scope={"type": "lifespan", "state": {}},
            receive=self._receive,
            send=self._send,
        )

    async def _cancel(self) -> None:
        task = self._task
        if task is None:
            return
        if task.done():
            if not task.cancelled():
                task.exception()
            return
        task.cancel()
        try:
            await asyncio.wait_for(task, timeout=1)
        except (asyncio.CancelledError, TimeoutError):
            pass
        except Exception:
            logger.debug("ASGI lifespan task raised while being cancelled", exc_info=True)

    async def _wait_for_event(self, event: asyncio.Event, timeout: float) -> bool:
        if self._task is None:
            return False
        waiter = asyncio.create_task(event.wait())
        try:
            await asyncio.wait(
                {self._task, waiter},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            if not waiter.done():
                waiter.cancel()
                try:
                    await waiter
                except asyncio.CancelledError:
                    pass
        return event.is_set()

    def _task_failure(self, stage: str) -> LifespanError:
        assert self._task is not None
        if self._task.cancelled():
            return LifespanError(f"ASGI application was cancelled during {stage}")
        exception = self._task.exception()
        if exception is not None:
            return LifespanError(f"ASGI application failed during {stage}: {exception!r}")
        return LifespanError(f"ASGI application returned without sending lifespan.{stage}.complete")

    async def startup(self, timeout: float | None = None) -> None:
        timeout = self.STARTUP_TIMEOUT if timeout is None else timeout
        self._task = asyncio.create_task(self._run(), name="asgi-lifespan")
        completed = await self._wait_for_event(self._startup_done, timeout)
        if not completed:
            if self._task.done():
                raise self._task_failure("startup")
            await self._cancel()
            raise LifespanError(f"ASGI application startup did not complete within {timeout}s")
        if self._startup_error is not None:
            await self._cancel()
            raise LifespanError(f"ASGI application failed to start: {self._startup_error}")
        if self._task.done():
            if self._task.cancelled():
                raise LifespanError("ASGI application was cancelled during startup")
            exception = self._task.exception()
            if exception is not None:
                raise LifespanError(f"ASGI application failed during startup: {exception!r}") from exception

    async def shutdown(self, timeout: float | None = None) -> None:
        timeout = self.SHUTDOWN_TIMEOUT if timeout is None else timeout
        if self._task is None:
            return
        if self._task.done():
            if self._task.cancelled():
                return
            exception = self._task.exception()
            if exception is not None:
                raise LifespanError(f"ASGI application failed during its lifetime: {exception!r}") from exception
            return
        self._shutdown_requested.set()
        completed = await self._wait_for_event(self._shutdown_done, timeout)
        if not completed:
            if self._task.done():
                raise self._task_failure("shutdown")
            await self._cancel()
            raise LifespanError(f"ASGI application shutdown did not complete within {timeout}s")
        if self._shutdown_error is not None:
            await self._cancel()
            raise LifespanError(f"ASGI application failed to stop: {self._shutdown_error}")
        if not self._task.done():
            try:
                await asyncio.wait_for(asyncio.shield(self._task), timeout=1)
            except TimeoutError:
                await self._cancel()
            except Exception as error:
                raise LifespanError(f"ASGI application failed during shutdown: {error!r}") from error
        elif not self._task.cancelled():
            exception = self._task.exception()
            if exception is not None:
                raise LifespanError(f"ASGI application failed during shutdown: {exception!r}") from exception


def _import_entrypoint(entrypoint: str):
    """Import and return the object specified by an 'module.path:attr' entrypoint."""
    module_name, app_name = entrypoint.split(":", 1)
    module = __import__(module_name)
    for level in module_name.split(".")[1:]:
        module = getattr(module, level)
    return getattr(module, app_name)


async def setup_code_asgi(code: bytes, encoding: Encoding, entrypoint: str) -> ASGIApplication:
    # Allow importing packages from /opt/packages, give it priority
    sys.path.insert(0, "/opt/packages")

    logger.debug("Extracting code")
    app: ASGIApplication
    if encoding == Encoding.squashfs:
        sys.path.insert(0, "/opt/code")
        logger.debug("import module")
        app = _import_entrypoint(entrypoint)
    elif encoding == Encoding.zip:
        # Unzip in /opt and import the entrypoint from there
        if not os.path.exists("/opt/archive.zip"):
            Path("/opt/archive.zip").write_bytes(code)
            logger.debug("Run unzip")
            subprocess.run(["unzip", "-q", "/opt/archive.zip", "-d", "/opt"], check=False)
        sys.path.insert(0, "/opt")
        logger.debug("import module")
        app = _import_entrypoint(entrypoint)
        logger.debug("import done")
    elif encoding == Encoding.plain:
        # Execute the code and extract the entrypoint
        locals: dict[str, Any] = {}
        exec(code, globals(), locals)
        app = locals[entrypoint]
    else:
        raise ValueError(f"Unknown encoding '{encoding}'")
    return ASGIApplication(app)


def setup_code_executable(code: bytes, encoding: Encoding, entrypoint: str) -> subprocess.Popen:
    logger.debug("Extracting code")
    if encoding == Encoding.squashfs:
        path = f"/opt/code/{entrypoint}"
        if not os.path.isfile(path):
            subprocess.run(["find", "/opt/code/"], check=False)
            raise FileNotFoundError(f"No such file: {path}")
        subprocess.run(["chmod", "+x", path], check=True)
    elif encoding == Encoding.zip:
        Path("/opt/archive.zip").write_bytes(code)
        logger.debug("Run unzip")
        os.makedirs("/opt/code", exist_ok=True)
        subprocess.run(["unzip", "-q", "/opt/archive.zip", "-d", "/opt/code"], check=False)
        path = f"/opt/code/{entrypoint}"
        if not os.path.isfile(path):
            subprocess.run(["find", "/opt/code"], check=False)
            raise FileNotFoundError(f"No such file: {path}")
        subprocess.run(["chmod", "+x", path], check=True)
    elif encoding == Encoding.plain:
        os.makedirs("/opt/code", exist_ok=True)
        path = f"/opt/code/{entrypoint}"
        Path(path).write_bytes(code)
        subprocess.run(["chmod", "+x", path], check=True)
    else:
        raise ValueError(f"Unknown encoding '{encoding}'. This should never happen.")

    process = subprocess.Popen(path)
    return process


async def setup_code(
    code: bytes,
    encoding: Encoding,
    entrypoint: str,
    interface: Interface,
) -> ASGIApplication | subprocess.Popen:
    if interface == Interface.asgi:
        return await setup_code_asgi(code=code, encoding=encoding, entrypoint=entrypoint)
    elif interface == Interface.executable:
        return setup_code_executable(code=code, encoding=encoding, entrypoint=entrypoint)
    else:
        raise ValueError("Invalid interface. This should never happen.")


MAX_ASGI_RESPONSE_MESSAGES = 10_000


async def run_python_code_http(application: ASGIApplication, scope: dict) -> tuple[dict, dict, str, bytes | None]:
    logger.debug("Running code")
    # Execute in the same process, saves ~20ms than a subprocess

    scope_type = scope.get("type")
    if scope_type not in ("http", "aleph.message"):
        raise ASGIProtocolError(f"Unsupported ASGI scope type: {scope_type!r}")

    # The body should not be part of the ASGI scope itself
    scope_body: bytes = scope.pop("body")
    receive_type = "http.request" if scope_type == "http" else "aleph.message"

    async def receive():
        return {"type": receive_type, "body": scope_body, "more_body": False}

    response_start: dict | None = None
    response_body: dict | None = None
    body_parts: list[bytes] = []
    complete = asyncio.Event()
    protocol_error: str | None = None
    message_count = 0

    async def send(message: dict) -> None:
        nonlocal response_start, response_body, protocol_error, message_count
        await asyncio.sleep(0)
        if protocol_error is not None:
            raise ASGIProtocolError(protocol_error)

        def fail(reason: str):
            nonlocal protocol_error
            protocol_error = reason
            complete.set()
            raise ASGIProtocolError(reason)

        message_count += 1
        if message_count > MAX_ASGI_RESPONSE_MESSAGES:
            fail(f"ASGI application sent more than {MAX_ASGI_RESPONSE_MESSAGES} response messages")
        if not isinstance(message, dict):
            fail(f"ASGI response must be a mapping, got {type(message).__name__}")
        message_type = message.get("type")
        if scope_type == "http":
            if complete.is_set():
                fail(f"ASGI application sent {message_type!r} after completing its response")
            if message_type == "http.response.start":
                if response_start is not None:
                    fail("ASGI application sent http.response.start twice")
                response_start = message
            elif message_type == "http.response.body":
                if response_start is None:
                    fail("ASGI application sent http.response.body before http.response.start")
                chunk = message.get("body", b"")
                if not isinstance(chunk, bytes):
                    fail(f"ASGI response body must be bytes, got {type(chunk).__name__}")
                body_parts.append(chunk)
                if not message.get("more_body", False):
                    response_body = {"type": "http.response.body", "body": b"".join(body_parts)}
                    complete.set()
            else:
                fail(f"Unexpected ASGI response message for http scope: {message_type!r}")
        else:
            if response_body is not None:
                fail("ASGI application sent more than one response message")
            response_body = message
            complete.set()

    logger.debug("Awaiting application...")
    task = asyncio.create_task(application(scope, receive, send))
    completion_waiter = asyncio.create_task(complete.wait())
    try:
        await asyncio.wait({task, completion_waiter}, return_when=asyncio.FIRST_COMPLETED)
        if protocol_error is not None:
            raise ASGIProtocolError(protocol_error)
        if not complete.is_set():
            if task.cancelled():
                raise ASGIProtocolError("ASGI application was cancelled before sending a response")
            exception = task.exception()
            if exception is not None:
                raise exception
            expected = (
                "http.response.start" if scope_type == "http" and response_start is None else "http.response.body"
            )
            raise ASGIProtocolError(f"ASGI application returned without sending {expected}")
        # The response is complete. Give a well-behaved app a moment to return
        # from its call, then stop it rather than letting it keep this handler
        # alive indefinitely.
        if not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=1.0)
            except TimeoutError:
                pass
            except Exception:
                raise
        if task.done():
            if task.cancelled():
                raise ASGIProtocolError("ASGI application was cancelled after sending its response")
            exception = task.exception()
            if exception is not None:
                raise exception
    finally:
        if not completion_waiter.done():
            completion_waiter.cancel()
            try:
                await completion_waiter
            except asyncio.CancelledError:
                pass
        if not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=1)
            except (asyncio.CancelledError, TimeoutError):
                pass
            except Exception:
                logger.debug("ASGI application raised while being cancelled", exc_info=True)

    logger.debug("Waiting for headers")
    headers: dict
    if scope_type == "http":
        assert response_start is not None
        headers = response_start
    else:
        headers = {}

    logger.debug("Waiting for body")
    assert response_body is not None

    logger.debug("Waiting for buffer")

    logger.debug(f"Headers {headers}")
    logger.debug(f"Body {response_body}")

    # Since Python code runs asynchronously in the same process, sharing the global sys.stdout, prints from an
    # individual call cannot be isolated from other calls.
    output = ""

    logger.debug("Getting output data")
    output_data: bytes
    if os.path.isdir("/data") and os.listdir("/data"):
        make_archive("/opt/output", "zip", "/data")
        with open("/opt/output.zip", "rb") as output_zipfile:
            output_data = output_zipfile.read()
    else:
        output_data = b""

    logger.debug("Returning result")
    return headers, response_body, output, output_data


async def make_request(session, scope):
    async with session.request(
        scope["method"],
        url="http://localhost:8080{}".format(scope["path"]),
        params=scope["query_string"],
        headers=[(a.decode("utf-8"), b.decode("utf-8")) for a, b in scope["headers"]],
        data=scope.get("body", None),
    ) as resp:
        headers = {
            "headers": [(a.encode("utf-8"), b.encode("utf-8")) for a, b in resp.headers.items()],
            "status": resp.status,
        }
        body = {"body": await resp.content.read()}
    return headers, body


def show_loading():
    body = {"body": Path("/root/loading.html").read_text()}
    headers = {
        "headers": [
            [b"Content-Type", b"text/html"],
            [b"Connection", b"keep-alive"],
            [b"Keep-Alive", b"timeout=5"],
            [b"Transfer-Encoding", b"chunked"],
        ],
        "status": 503,
    }
    return headers, body


async def run_executable_http(scope: dict) -> tuple[dict, dict, str, bytes | None]:
    logger.debug("Calling localhost")

    max_retries = 60
    timeout = aiohttp.ClientTimeout(total=5)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for attempt in range(1, max_retries + 1):
            try:
                headers, body = await make_request(session, scope)
                output = ""
                output_data = None
                logger.debug("Returning result")
                return headers, body, output, output_data
            except aiohttp.ClientError:
                if attempt == max_retries:
                    logger.warning(
                        "Executable HTTP server not reachable after %d attempts",
                        max_retries,
                    )
                    headers, body = show_loading()
                    return headers, body, "", None
                await asyncio.sleep(attempt * 0.05)

    # Unreachable: loop always returns on success or max_retries
    headers, body = show_loading()
    return headers, body, "", None


async def process_instruction(
    instruction: bytes,
    interface: Interface,
    application: ASGIApplication | subprocess.Popen,
    lifespan_manager: LifespanManager | None = None,
) -> AsyncIterable[bytes]:
    if instruction == b"halt":
        logger.info("Received halt command")
        subprocess.run(["sync"], check=False)
        logger.debug("Filesystems synced")
        if isinstance(application, subprocess.Popen):
            application.terminate()
            logger.debug("Application terminated")
            # application.communicate()
        elif lifespan_manager is not None:
            try:
                await lifespan_manager.shutdown()
            except Exception as error:
                logger.error(f"ASGI application shutdown failed: {error}")
        yield b"STOP\n"
        logger.debug("Supervisor informed of halt")
        raise ShutdownException
    elif instruction.startswith(b"!"):
        # Execute shell commands in the form `!ls /`
        msg = instruction[1:].decode()
        try:
            process_output = subprocess.check_output(msg, stderr=subprocess.STDOUT, shell=True)
            yield process_output
        except subprocess.CalledProcessError as error:
            yield str(error).encode() + b"\n" + error.output
    else:
        # Python
        logger.debug("msgpack.loads (")
        msg_ = msgpack.loads(instruction, raw=False)
        logger.debug("msgpack.loads )")
        payload = RunCodePayload(**msg_)

        request_timeout = payload.scope.pop("aleph.timeout", None)
        output: str | None = None
        try:
            headers: dict
            body: dict
            output_data: bytes | None

            if interface == Interface.asgi:
                application = cast(ASGIApplication, application)
                execution = run_python_code_http(application=application, scope=payload.scope)
            elif interface == Interface.executable:
                execution = run_executable_http(scope=payload.scope)
            else:
                raise ValueError("Unknown interface. This should never happen")

            if isinstance(request_timeout, (int, float)) and request_timeout > 0:
                timeout = float(request_timeout) + REQUEST_TIMEOUT_GRACE_SECONDS
                headers, body, output, output_data = await asyncio.wait_for(execution, timeout=timeout)
            else:
                headers, body, output, output_data = await execution

            result = {
                "headers": headers,
                "body": body,
                "output": output,
                "output_data": output_data,
            }
            yield msgpack.dumps(result, use_bin_type=True)
        except Exception as error:
            yield msgpack.dumps(
                {
                    "error": str(error),
                    "traceback": str(traceback.format_exc()),
                    "output": output,
                }
            )


def receive_data_length(client) -> int:
    """Receive the length of the data to follow."""
    buffer = b""
    for _ in range(9):
        byte = client.recv(1)
        if byte == b"":
            raise ConnectionError("VSOCK connection closed while reading data length")
        if byte == b"\n":
            break
        buffer += byte
    try:
        return int(buffer)
    except ValueError as error:
        raise ConnectionError(f"Invalid data length received: {buffer!r}") from error


def load_configuration(data: bytes) -> ConfigurationPayload:
    msg_ = msgpack.loads(data, raw=False)
    msg_["volumes"] = [Volume(**volume_dict) for volume_dict in msg_.get("volumes", [])]
    return ConfigurationPayload(**msg_)


def receive_config(client) -> ConfigurationPayload:
    length = receive_data_length(client)
    data = b""
    while len(data) < length:
        data += client.recv(1024 * 1024)
    return load_configuration(data)


def setup_system(config: ConfigurationPayload):
    # Linux host names are limited to 63 characters. We therefore use the base32 representation
    # of the item_hash instead of its common base16 representation.
    item_hash_binary: bytes = base64.b16decode(config.vm_hash.encode().upper())
    hostname = base64.b32encode(item_hash_binary).decode().strip("=").lower()
    setup_hostname(hostname)

    setup_variables(config.variables)
    setup_volumes(config.volumes)
    setup_network(
        ipv4=config.ip,
        ipv6=config.ipv6,
        ipv4_gateway=config.route,
        ipv6_gateway=config.ipv6_gateway,
        dns_servers=config.dns_servers,
    )
    setup_input_data(config.input_data)
    if authorized_keys := config.authorized_keys:
        setup_authorized_keys(authorized_keys)
    logger.debug("Setup finished")


def umount_volumes(volumes: list[Volume]):
    "Umount user related filesystems"
    subprocess.run(["sync"], check=False)
    for volume in volumes:
        logger.debug(f"Umounting /dev/{volume.device} on {volume.mount}")
        subprocess.run(["umount", volume.mount], check=False)


async def main() -> None:
    client, addr = s.accept()

    logger.debug("Receiving setup...")
    config = receive_config(client)
    setup_system(config)

    lifespan_manager: LifespanManager | None = None
    try:
        app: ASGIApplication | subprocess.Popen = await setup_code(
            config.code, config.encoding, config.entrypoint, config.interface
        )
        if config.interface == Interface.asgi:
            lifespan_manager = LifespanManager(cast(ASGIApplication, app))
            await lifespan_manager.startup()
        client.send(msgpack.dumps({"success": True}))
    except Exception as error:
        client.send(
            msgpack.dumps(
                {
                    "success": False,
                    "error": str(error),
                    "traceback": str(traceback.format_exc()),
                }
            )
        )
        logger.exception("Program could not be started")
        raise

    class ServerReference:
        "Reference used to close the server from within `handle_instruction"

        server: asyncio.AbstractServer

    server_reference = ServerReference()

    async def handle_instruction(reader, writer):
        data = await reader.read(10_000_000)  # Max 10 MB

        logger.debug("Init received msg")
        if logger.level <= logging.DEBUG:
            data_to_print = f"{data[:500]}..." if len(data) > 500 else data
            logger.debug(f"<<<\n\n{data_to_print}\n\n>>>")

        try:
            async for result in process_instruction(
                instruction=data,
                interface=config.interface,
                application=app,
                lifespan_manager=lifespan_manager,
            ):
                try:
                    writer.write(result)
                    await writer.drain()
                except (BrokenPipeError, ConnectionResetError):
                    logger.debug("Instruction client disconnected")
                    return

                logger.debug("Instruction processed")
        except ShutdownException:
            logger.info("Initiating shutdown")
            try:
                writer.write(b"STOPZ\n")
                await writer.drain()
            except (BrokenPipeError, ConnectionResetError):
                logger.debug("Shutdown client disconnected")
            logger.debug("Shutdown confirmed to supervisor")
            server_reference.server.close()
            logger.debug("Supervisor socket server closed")
        finally:
            writer.close()

    server = await asyncio.start_server(handle_instruction, sock=s)
    server_reference.server = server

    addr = server.sockets[0].getsockname()
    print(f"Serving on {addr}")

    try:
        async with server:
            await server.serve_forever()
    except asyncio.CancelledError:
        logger.debug("Server was properly cancelled")
    finally:
        logger.warning("System shutdown")
        server.close()
        logger.debug("Server closed")
        umount_volumes(config.volumes)
        logger.debug("User volumes unmounted")


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)
    asyncio.run(main())

    logger.info("Unmounting system filesystems")
    subprocess.run(["umount", "/dev/shm"], check=False)
    subprocess.run(["umount", "/dev/pts"], check=False)
    subprocess.run(["umount", "-a"], check=False)

    logger.info("Sending reboot syscall")
    # Send reboot syscall, see man page
    # https://man7.org/linux/man-pages/man2/reboot.2.html
    libc = ctypes.CDLL(None)
    libc.syscall(169, 0xFEE1DEAD, 672274793, 0x1234567, None)
    # The exit should not happen due to system halt.
    sys.exit(0)
