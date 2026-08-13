import asyncio
import os
import socket
from pathlib import Path
from unittest.mock import AsyncMock, patch

import anyio
import pytest

from lib.bloodhound_api import (
    BloodhoundBaseClient,
    BloodhoundConnectionError,
    BloodhoundError,
)
from lib.collection_upload import CollectionUploadClient


COLLECTION_URL = (
    "https://api.example.com/api/mcp/bloodhound/collection?capability=secret"
)
PUBLIC_ADDRESS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
PRIVATE_ADDRESS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]


class FakeStream:
    def __init__(self, response: bytes):
        self.responses = [response]
        self.sent = bytearray()
        self.closed = False

    async def send(self, data: bytes) -> None:
        self.sent.extend(data)

    async def receive(self, max_bytes: int) -> bytes:
        if self.responses:
            return self.responses.pop(0)
        raise anyio.EndOfStream

    async def aclose(self) -> None:
        self.closed = True


def make_client() -> CollectionUploadClient:
    base_client = BloodhoundBaseClient(
        domain="bloodhound.example.com",
        token_id="token-id",
        token_key="token-key",
    )
    return CollectionUploadClient(base_client, 500 * 1024 * 1024)


def successful_response(body: bytes) -> bytes:
    return (
        b"HTTP/1.1 200 OK\r\nContent-Length: "
        + str(len(body)).encode("ascii")
        + b"\r\nConnection: close\r\n\r\n"
        + body
    )


class TestCollectionUrlValidation:
    def test_accepts_exact_configured_origin_and_path(self):
        client = make_client()
        with patch.dict(os.environ, {"WARLOCK_API_ORIGIN": "https://api.example.com"}):
            assert client._validate_collection_url(COLLECTION_URL) == (
                "api.example.com",
                443,
                "/api/mcp/bloodhound/collection?capability=secret",
            )

    @pytest.mark.parametrize(
        "collection_url",
        [
            "https://other.example.com/api/mcp/bloodhound/collection?capability=x",
            "https://api.example.com/api/mcp/bloodhound/other?capability=x",
            "http://api.example.com/api/mcp/bloodhound/collection?capability=x",
            "https://user:pass@api.example.com/api/mcp/bloodhound/collection",
        ],
    )
    def test_rejects_other_origins_paths_and_credentials(self, collection_url):
        client = make_client()
        with patch.dict(os.environ, {"WARLOCK_API_ORIGIN": "https://api.example.com"}):
            with pytest.raises(ValueError):
                client._validate_collection_url(collection_url)

    def test_requires_configured_origin(self):
        client = make_client()
        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(ValueError, match="WARLOCK_API_ORIGIN"):
                client._validate_collection_url(COLLECTION_URL)


class TestPinnedCollectionDownload:
    def test_pins_public_ip_and_retains_tls_hostname_without_proxies(self, tmp_path):
        client = make_client()
        stream = FakeStream(successful_response(b"collection"))
        destination = tmp_path / "collection.zip"

        with (
            patch.dict(
                os.environ,
                {
                    "WARLOCK_API_ORIGIN": "https://api.example.com",
                    "HTTPS_PROXY": "https://127.0.0.1:8443",
                    "NETRC": "/tmp/untrusted-netrc",
                },
            ),
            patch(
                "lib.collection_upload.anyio.getaddrinfo",
                new=AsyncMock(return_value=PUBLIC_ADDRESS),
            ) as getaddrinfo,
            patch(
                "lib.collection_upload.anyio.connect_tcp",
                new=AsyncMock(return_value=stream),
            ) as connect_tcp,
        ):
            host, port, target = client._validate_collection_url(COLLECTION_URL)
            size = asyncio.run(
                client._download_collection(
                    host,
                    port,
                    target,
                    destination,
                    None,
                )
            )

        assert size == len(b"collection")
        assert destination.read_bytes() == b"collection"
        getaddrinfo.assert_awaited_once_with(
            "api.example.com", 443, type=socket.SOCK_STREAM
        )
        connect_tcp.assert_awaited_once_with(
            remote_host="8.8.8.8",
            remote_port=443,
            tls=True,
            tls_hostname="api.example.com",
            tls_standard_compatible=False,
        )
        assert b"Host: api.example.com" in stream.sent
        assert b"127.0.0.1" not in stream.sent

    def test_reresolves_and_revalidates_after_connection_failure(self, tmp_path):
        client = make_client()
        destination = tmp_path / "collection.zip"

        with (
            patch(
                "lib.collection_upload.anyio.getaddrinfo",
                new=AsyncMock(side_effect=[PUBLIC_ADDRESS, PRIVATE_ADDRESS]),
            ) as getaddrinfo,
            patch(
                "lib.collection_upload.anyio.connect_tcp",
                new=AsyncMock(side_effect=OSError("connection failed")),
            ) as connect_tcp,
            patch(
                "lib.collection_upload.anyio.sleep",
                new=AsyncMock(),
            ),
        ):
            with pytest.raises(ValueError, match="public addresses"):
                asyncio.run(
                    client._download_collection(
                        "api.example.com",
                        443,
                        "/api/mcp/bloodhound/collection?capability=secret",
                        destination,
                        None,
                    )
                )

        assert getaddrinfo.await_count == 2
        assert connect_tcp.await_count == 1

    def test_retries_transient_failures_with_fresh_resolution(self, tmp_path):
        client = make_client()
        stream = FakeStream(successful_response(b"{}"))
        destination = tmp_path / "collection.json"

        with (
            patch(
                "lib.collection_upload.anyio.getaddrinfo",
                new=AsyncMock(side_effect=[PUBLIC_ADDRESS, PUBLIC_ADDRESS]),
            ) as getaddrinfo,
            patch(
                "lib.collection_upload.anyio.connect_tcp",
                new=AsyncMock(side_effect=[OSError("reset"), stream]),
            ) as connect_tcp,
            patch(
                "lib.collection_upload.anyio.sleep",
                new=AsyncMock(),
            ) as sleep,
        ):
            result = asyncio.run(
                client._download_collection(
                    "api.example.com",
                    443,
                    "/api/mcp/bloodhound/collection?capability=secret",
                    destination,
                    None,
                )
            )

        assert result == 2
        assert getaddrinfo.await_count == 2
        assert connect_tcp.await_count == 2
        sleep.assert_awaited_once_with(1)


class TestBloodHoundUploadContract:
    def test_rejects_malformed_start_response(self):
        client = make_client()
        client._request_json = AsyncMock(return_value={"data": {"id": "42"}})

        with pytest.raises(BloodhoundError, match="job ID"):
            asyncio.run(client._start_upload())

    def test_rejects_malformed_ingest_response(self):
        client = make_client()
        client._request_json = AsyncMock(return_value={"data": "not-a-list"})

        with pytest.raises(BloodhoundError, match="invalid ingest job response"):
            asyncio.run(client._get_upload_job(42))

    @pytest.mark.parametrize("status", [-1, 3, 4, 5, 8])
    def test_raises_for_each_terminal_failure_status(self, status):
        client = make_client()
        client._get_upload_job = AsyncMock(return_value={"id": 42, "status": status})

        with pytest.raises(BloodhoundError, match=f"terminal status {status}"):
            asyncio.run(client._wait_for_ingestion(42, 60))

    def test_preserves_success_terminal_status(self):
        client = make_client()
        client._get_upload_job = AsyncMock(return_value={"id": 42, "status": 2})

        assert asyncio.run(client._wait_for_ingestion(42, 60))["status"] == 2

    def test_retries_transient_status_requests(self):
        client = make_client()
        client._request_json = AsyncMock(
            side_effect=[
                BloodhoundConnectionError("first"),
                BloodhoundConnectionError("second"),
                {"data": [{"id": 42, "status": 2}]},
            ]
        )

        with patch(
            "lib.collection_upload.anyio.sleep",
            new=AsyncMock(),
        ) as sleep:
            result = asyncio.run(client._get_upload_job(42))

        assert result["status"] == 2
        assert sleep.await_args_list[0].args == (1,)
        assert sleep.await_args_list[1].args == (2,)

    def test_streams_signed_file_without_read_bytes(self, tmp_path):
        client = make_client()
        collection = tmp_path / "collection.zip"
        collection.write_bytes(b"collection-data")
        captured = {}

        async def capture_request(method, uri, headers, content=None):
            chunks = []
            async for chunk in content:
                chunks.append(chunk)
            captured.update(
                method=method,
                uri=uri,
                headers=headers,
                body=b"".join(chunks),
            )
            return b""

        client._send_api_request = capture_request
        with patch.object(Path, "read_bytes", side_effect=AssertionError):
            asyncio.run(
                client._request_file(
                    "POST",
                    "/api/v2/file-upload/42",
                    collection,
                    "application/zip",
                )
            )

        assert captured["body"] == b"collection-data"
        assert captured["headers"]["Content-Length"] == str(len(b"collection-data"))
        assert captured["headers"]["Signature"]


class TestCancellationAndCleanup:
    def test_cancellation_during_download_does_not_start_mutation(self):
        client = make_client()
        download_started = anyio.Event()
        client._start_upload = AsyncMock()

        async def blocked_download(*args):
            download_started.set()
            await anyio.sleep_forever()

        client._download_collection = blocked_download

        async def scenario():
            async with anyio.create_task_group() as task_group:
                task_group.start_soon(
                    client.upload_collection_url,
                    COLLECTION_URL,
                    "collection.zip",
                    None,
                    60,
                )
                await download_started.wait()
                task_group.cancel_scope.cancel()

        with patch.dict(os.environ, {"WARLOCK_API_ORIGIN": "https://api.example.com"}):
            anyio.run(scenario)

        client._start_upload.assert_not_awaited()

    def test_cancellation_during_mutation_finishes_end_and_cleans_temp_file(self):
        client = make_client()
        mutation_started = anyio.Event()
        calls = []
        created_path = None

        async def download(host, port, target, destination, expected_sha256):
            nonlocal created_path
            created_path = destination
            destination.write_bytes(b"collection")
            return len(b"collection")

        async def start_upload():
            calls.append("start")
            mutation_started.set()
            await anyio.sleep(0)
            return 42

        async def upload_file(*args):
            calls.append("upload")

        async def end_upload(*args):
            calls.append("end")

        async def wait_for_ingestion(*args):
            calls.append("wait")
            await anyio.sleep(0)
            return {"id": 42, "status": 2}

        client._download_collection = download
        client._start_upload = start_upload
        client._request_file = upload_file
        client._request_empty = end_upload
        client._wait_for_ingestion = wait_for_ingestion

        async def scenario():
            async with anyio.create_task_group() as task_group:
                task_group.start_soon(
                    client.upload_collection_url,
                    COLLECTION_URL,
                    "collection.zip",
                    None,
                    60,
                )
                await mutation_started.wait()
                task_group.cancel_scope.cancel()

        with patch.dict(os.environ, {"WARLOCK_API_ORIGIN": "https://api.example.com"}):
            anyio.run(scenario)

        assert calls[:3] == ["start", "upload", "end"]
        assert created_path is not None
        assert not created_path.exists()

    def test_temp_file_is_cleaned_after_upload_error(self):
        client = make_client()
        created_path = None

        async def download(host, port, target, destination, expected_sha256):
            nonlocal created_path
            created_path = destination
            destination.write_bytes(b"collection")
            return len(b"collection")

        client._download_collection = download
        client._start_upload = AsyncMock(
            side_effect=BloodhoundError("BloodHound rejected upload")
        )

        with patch.dict(os.environ, {"WARLOCK_API_ORIGIN": "https://api.example.com"}):
            with pytest.raises(BloodhoundError):
                asyncio.run(
                    client.upload_collection_url(
                        COLLECTION_URL,
                        "collection.zip",
                        None,
                        60,
                    )
                )

        assert created_path is not None
        assert not created_path.exists()
