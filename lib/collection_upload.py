"""Secure Warlock-to-BloodHound collection transfer."""

import base64
import datetime
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import socket
import tempfile
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit

import anyio
import h11
import httpx

from lib.bloodhound_api import (
    BloodhoundBaseClient,
    BloodhoundConnectionError,
    BloodhoundError,
)


logger = logging.getLogger(__name__)


class _RetryableDownloadError(Exception):
    pass


class _RetryableApiError(BloodhoundConnectionError):
    pass


class BloodhoundUploadJobError(BloodhoundError):
    pass


class _AsyncFileStream(httpx.AsyncByteStream):
    def __init__(self, path: Path, chunk_size: int):
        self.path = path
        self.chunk_size = chunk_size

    async def __aiter__(self):
        async with await anyio.open_file(self.path, "rb") as source:
            while chunk := await source.read(self.chunk_size):
                yield chunk


class CollectionUploadClient:
    """Fetch one Warlock capability URL and ingest it into BloodHound."""

    COLLECTION_PATH = "/api/mcp/bloodhound/collection"
    FILE_CHUNK_SIZE = 1024 * 1024
    DOWNLOAD_ATTEMPTS = 3
    DOWNLOAD_CONNECT_TIMEOUT_SECONDS = 10
    DOWNLOAD_READ_TIMEOUT_SECONDS = 30
    DOWNLOAD_TOTAL_TIMEOUT_SECONDS = 900
    API_CONNECT_TIMEOUT_SECONDS = 10
    API_READ_TIMEOUT_SECONDS = 60
    API_WRITE_TIMEOUT_SECONDS = 600
    API_POOL_TIMEOUT_SECONDS = 10
    API_RESPONSE_LIMIT_BYTES = 1024 * 1024
    API_READ_ATTEMPTS = 3
    POLL_INTERVAL_SECONDS = 5
    MAX_INGEST_TIMEOUT_SECONDS = 3600
    VALID_EXTENSIONS = {".zip", ".json"}
    NONTERMINAL_STATUSES = {0, 1, 6, 7}
    SUCCESS_STATUS = 2
    FAILURE_STATUSES = {-1, 3, 4, 5, 8}

    def __init__(self, base_client: BloodhoundBaseClient, max_file_size: int):
        self.base_client = base_client
        self.max_file_size = max_file_size

    def configured_warlock_origin(self) -> tuple[str, int]:
        configured_origin = os.getenv("WARLOCK_API_ORIGIN")
        if not configured_origin:
            raise ValueError(
                "WARLOCK_API_ORIGIN must be configured for collection URL uploads"
            )

        parsed = urlsplit(configured_origin)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("WARLOCK_API_ORIGIN must be an HTTPS origin")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("WARLOCK_API_ORIGIN must not include credentials")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("WARLOCK_API_ORIGIN must not include a path or query")
        try:
            port = parsed.port or 443
        except ValueError as error:
            raise ValueError("WARLOCK_API_ORIGIN includes an invalid port") from error
        return parsed.hostname, port

    def _validate_collection_url(self, collection_url: str) -> tuple[str, int, str]:
        configured_host, configured_port = self.configured_warlock_origin()
        parsed = urlsplit(collection_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Collection URL must use HTTPS")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Collection URL must not include credentials")
        if parsed.fragment:
            raise ValueError("Collection URL must not include a fragment")
        if parsed.path != self.COLLECTION_PATH:
            raise ValueError("Collection URL path is not allowed")
        try:
            port = parsed.port or 443
        except ValueError as error:
            raise ValueError("Collection URL includes an invalid port") from error
        if parsed.hostname != configured_host or port != configured_port:
            raise ValueError("Collection URL origin does not match WARLOCK_API_ORIGIN")

        request_target = parsed.path
        if parsed.query:
            request_target = f"{request_target}?{parsed.query}"
        return parsed.hostname, port, request_target

    def _validate_file_name(self, file_name: str) -> None:
        if not file_name or Path(file_name).name != file_name:
            raise ValueError("file_name must be a base file name")
        if "/" in file_name or "\\" in file_name:
            raise ValueError("file_name must not include path separators")
        if Path(file_name).suffix.lower() not in self.VALID_EXTENSIONS:
            raise ValueError("file_name must end in .zip or .json")

    def _validate_expected_sha256(self, expected_sha256: Optional[str]) -> None:
        if expected_sha256 is None:
            return
        if re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256) is None:
            raise ValueError(
                "expected_sha256 must be a 64-character hexadecimal digest"
            )

    def _validate_timeout_seconds(self, timeout_seconds: int) -> None:
        if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool):
            raise ValueError("timeout_seconds must be an integer")
        if not 0 < timeout_seconds <= self.MAX_INGEST_TIMEOUT_SECONDS:
            raise ValueError(
                f"timeout_seconds must be between 1 and "
                f"{self.MAX_INGEST_TIMEOUT_SECONDS}"
            )

    async def _resolve_public_addresses(self, host: str, port: int) -> list[str]:
        try:
            with anyio.fail_after(self.DOWNLOAD_CONNECT_TIMEOUT_SECONDS):
                addresses = await anyio.getaddrinfo(
                    host,
                    port,
                    type=socket.SOCK_STREAM,
                )
        except (OSError, TimeoutError) as error:
            raise _RetryableDownloadError(
                "Collection host resolution failed"
            ) from error

        public_addresses = []
        for address in addresses:
            raw_address = address[4][0].split("%", 1)[0]
            try:
                parsed_address = ipaddress.ip_address(raw_address)
            except ValueError as error:
                raise ValueError(
                    "Collection host resolved to an invalid address"
                ) from error
            if not parsed_address.is_global:
                raise ValueError(
                    "Collection host must resolve only to public addresses"
                )
            normalized_address = parsed_address.compressed
            if normalized_address not in public_addresses:
                public_addresses.append(normalized_address)

        if not public_addresses:
            raise _RetryableDownloadError("Collection host did not resolve")
        return public_addresses

    def _host_header(self, host: str, port: int) -> str:
        formatted_host = f"[{host}]" if ":" in host else host
        return formatted_host if port == 443 else f"{formatted_host}:{port}"

    async def _receive_collection(
        self,
        stream: anyio.abc.ByteStream,
        host: str,
        port: int,
        request_target: str,
        destination: Path,
        expected_sha256: Optional[str],
    ) -> int:
        connection = h11.Connection(h11.CLIENT)
        request = h11.Request(
            method="GET",
            target=request_target,
            headers=[
                ("Host", self._host_header(host, port)),
                ("User-Agent", "bloodhound-mcp 0.1"),
                ("Accept", "application/octet-stream"),
                ("Accept-Encoding", "identity"),
                ("Connection", "close"),
            ],
        )
        await stream.send(connection.send(request))
        await stream.send(connection.send(h11.EndOfMessage()))

        response_received = False
        downloaded_bytes = 0
        digest = hashlib.sha256()

        async with await anyio.open_file(destination, "wb") as output:
            while True:
                event = connection.next_event()
                if event is h11.NEED_DATA:
                    try:
                        with anyio.fail_after(self.DOWNLOAD_READ_TIMEOUT_SECONDS):
                            data = await stream.receive(self.FILE_CHUNK_SIZE)
                    except anyio.EndOfStream:
                        data = b""
                    if not data:
                        connection.receive_data(b"")
                    else:
                        connection.receive_data(data)
                    continue

                if isinstance(event, h11.InformationalResponse):
                    continue
                if isinstance(event, h11.Response):
                    response_received = True
                    if 300 <= event.status_code < 400:
                        raise ValueError("Collection URL redirects are not allowed")
                    if event.status_code == 429 or event.status_code >= 500:
                        raise _RetryableDownloadError(
                            "Collection download returned a retryable status"
                        )
                    if event.status_code != 200:
                        raise BloodhoundError(
                            f"Collection download failed with HTTP status "
                            f"{event.status_code}"
                        )

                    content_lengths = [
                        value
                        for name, value in event.headers
                        if name.lower() == b"content-length"
                    ]
                    if len(content_lengths) > 1:
                        raise ValueError(
                            "Collection download returned conflicting "
                            "Content-Length headers"
                        )
                    if content_lengths:
                        try:
                            declared_size = int(content_lengths[0])
                        except ValueError as error:
                            raise ValueError(
                                "Collection download returned an invalid Content-Length"
                            ) from error
                        if declared_size > self.max_file_size:
                            raise ValueError("Collection file exceeds 500 MB limit")
                    continue

                if isinstance(event, h11.Data):
                    if not response_received:
                        raise _RetryableDownloadError(
                            "Collection response body arrived before headers"
                        )
                    downloaded_bytes += len(event.data)
                    if downloaded_bytes > self.max_file_size:
                        raise ValueError("Collection file exceeds 500 MB limit")
                    await output.write(event.data)
                    digest.update(event.data)
                    continue

                if isinstance(event, h11.EndOfMessage):
                    break
                if isinstance(event, h11.ConnectionClosed):
                    raise _RetryableDownloadError(
                        "Collection response closed before completion"
                    )

        if not response_received:
            raise _RetryableDownloadError("Collection response did not include headers")
        if downloaded_bytes == 0:
            raise ValueError("Collection file is empty")
        if expected_sha256 is not None and not hmac.compare_digest(
            digest.hexdigest(), expected_sha256.lower()
        ):
            raise ValueError("Collection file SHA-256 digest did not match")
        return downloaded_bytes

    async def _download_collection_once(
        self,
        host: str,
        port: int,
        request_target: str,
        destination: Path,
        expected_sha256: Optional[str],
        attempt: int,
    ) -> int:
        addresses = await self._resolve_public_addresses(host, port)
        pinned_address = addresses[(attempt - 1) % len(addresses)]

        stream = None
        try:
            with anyio.fail_after(self.DOWNLOAD_TOTAL_TIMEOUT_SECONDS):
                with anyio.fail_after(self.DOWNLOAD_CONNECT_TIMEOUT_SECONDS):
                    stream = await anyio.connect_tcp(
                        remote_host=pinned_address,
                        remote_port=port,
                        tls=True,
                        tls_hostname=host,
                        tls_standard_compatible=False,
                    )
                return await self._receive_collection(
                    stream,
                    host,
                    port,
                    request_target,
                    destination,
                    expected_sha256,
                )
        except (OSError, TimeoutError, h11.RemoteProtocolError) as error:
            raise _RetryableDownloadError("Collection download failed") from error
        finally:
            if stream is not None:
                await stream.aclose()

    async def _download_collection(
        self,
        host: str,
        port: int,
        request_target: str,
        destination: Path,
        expected_sha256: Optional[str],
    ) -> int:
        for attempt in range(1, self.DOWNLOAD_ATTEMPTS + 1):
            try:
                return await self._download_collection_once(
                    host,
                    port,
                    request_target,
                    destination,
                    expected_sha256,
                    attempt,
                )
            except _RetryableDownloadError as error:
                if attempt == self.DOWNLOAD_ATTEMPTS:
                    raise BloodhoundConnectionError(
                        "Collection download failed after bounded retries"
                    ) from error
                logger.warning(
                    "Collection download attempt failed",
                    extra={
                        "attempt": attempt,
                        "max_attempts": self.DOWNLOAD_ATTEMPTS,
                    },
                )
                await anyio.sleep(attempt)

        raise BloodhoundConnectionError("Collection download failed")

    def _signature_digester(
        self,
        method: str,
        uri: str,
        datetime_formatted: str,
    ) -> hmac.HMAC:
        digester = hmac.new(
            self.base_client.token_key.encode(),
            None,
            hashlib.sha256,
        )
        digester.update(f"{method}{uri}".encode())
        digester = hmac.new(digester.digest(), None, hashlib.sha256)
        digester.update(datetime_formatted[:13].encode())
        return hmac.new(digester.digest(), None, hashlib.sha256)

    def _signed_headers(
        self,
        method: str,
        uri: str,
        content_type: str,
        digester: Optional[hmac.HMAC] = None,
    ) -> dict[str, str]:
        datetime_formatted = datetime.datetime.now().astimezone().isoformat("T")
        request_digester = digester or self._signature_digester(
            method,
            uri,
            datetime_formatted,
        )
        return {
            "User-Agent": "bloodhound-api-client 0.1",
            "Authorization": f"bhesignature {self.base_client.token_id}",
            "RequestDate": datetime_formatted,
            "Signature": base64.b64encode(request_digester.digest()).decode("ascii"),
            "Content-Type": content_type,
        }

    def _api_timeout(self) -> httpx.Timeout:
        return httpx.Timeout(
            connect=self.API_CONNECT_TIMEOUT_SECONDS,
            read=self.API_READ_TIMEOUT_SECONDS,
            write=self.API_WRITE_TIMEOUT_SECONDS,
            pool=self.API_POOL_TIMEOUT_SECONDS,
        )

    async def _send_api_request(
        self,
        method: str,
        uri: str,
        headers: dict[str, str],
        content: Any = None,
    ) -> bytes:
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=self._api_timeout(),
                trust_env=False,
            ) as client:
                async with client.stream(
                    method,
                    self.base_client._format_url(uri),
                    headers=headers,
                    content=content,
                ) as response:
                    if not 200 <= response.status_code < 300:
                        if response.status_code == 429 or response.status_code >= 500:
                            raise _RetryableApiError(
                                "BloodHound API returned a retryable status"
                            )
                        raise BloodhoundError(
                            f"BloodHound API request failed with HTTP status "
                            f"{response.status_code}"
                        )
                    response_body = bytearray()
                    async for chunk in response.aiter_bytes():
                        response_body.extend(chunk)
                        if len(response_body) > self.API_RESPONSE_LIMIT_BYTES:
                            raise BloodhoundError(
                                "BloodHound API response exceeded the size limit"
                            )
                    return bytes(response_body)
        except httpx.RequestError as error:
            raise BloodhoundConnectionError("BloodHound API request failed") from error

    async def _request_json(self, method: str, uri: str) -> dict[str, Any]:
        headers = self._signed_headers(method, uri, "application/json")
        response_body = await self._send_api_request(method, uri, headers)
        try:
            payload = httpx.Response(200, content=response_body).json()
        except ValueError as error:
            raise BloodhoundError("BloodHound API returned invalid JSON") from error
        if not isinstance(payload, dict):
            raise BloodhoundError("BloodHound API returned an invalid response shape")
        return payload

    async def _request_empty(self, method: str, uri: str) -> None:
        headers = self._signed_headers(method, uri, "application/json")
        await self._send_api_request(method, uri, headers)

    async def _request_file(
        self,
        method: str,
        uri: str,
        path: Path,
        content_type: str,
    ) -> None:
        datetime_formatted = datetime.datetime.now().astimezone().isoformat("T")
        digester = self._signature_digester(method, uri, datetime_formatted)
        async with await anyio.open_file(path, "rb") as source:
            while chunk := await source.read(self.FILE_CHUNK_SIZE):
                digester.update(chunk)

        headers = {
            "User-Agent": "bloodhound-api-client 0.1",
            "Authorization": f"bhesignature {self.base_client.token_id}",
            "RequestDate": datetime_formatted,
            "Signature": base64.b64encode(digester.digest()).decode("ascii"),
            "Content-Type": content_type,
            "Content-Length": str(path.stat().st_size),
        }
        await self._send_api_request(
            method,
            uri,
            headers,
            content=_AsyncFileStream(path, self.FILE_CHUNK_SIZE),
        )

    async def _start_upload(self) -> int:
        payload = await self._request_json("POST", "/api/v2/file-upload/start")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise BloodhoundError("BloodHound returned an invalid upload response")
        job_id = data.get("id")
        if not isinstance(job_id, int) or isinstance(job_id, bool) or job_id <= 0:
            raise BloodhoundError("BloodHound returned an invalid upload job ID")
        return job_id

    async def _get_upload_job(self, job_id: int) -> dict[str, Any]:
        uri = "/api/v2/file-upload?" + urlencode({"id": f"eq:{job_id}", "limit": 1})
        for attempt in range(1, self.API_READ_ATTEMPTS + 1):
            try:
                payload = await self._request_json("GET", uri)
                break
            except BloodhoundConnectionError:
                if attempt == self.API_READ_ATTEMPTS:
                    raise
                logger.warning(
                    "BloodHound ingest status request failed",
                    extra={
                        "attempt": attempt,
                        "max_attempts": self.API_READ_ATTEMPTS,
                        "job_id": job_id,
                    },
                )
                await anyio.sleep(attempt)
        else:
            raise BloodhoundConnectionError("BloodHound ingest status request failed")

        jobs = payload.get("data")
        if not isinstance(jobs, list):
            raise BloodhoundError("BloodHound returned an invalid ingest job response")
        matching_jobs = [
            job for job in jobs if isinstance(job, dict) and job.get("id") == job_id
        ]
        if len(matching_jobs) != 1:
            raise BloodhoundError("BloodHound ingest job was not found")
        status = matching_jobs[0].get("status")
        if not isinstance(status, int) or isinstance(status, bool):
            raise BloodhoundError("BloodHound ingest job returned an invalid status")
        return matching_jobs[0]

    async def _wait_for_ingestion(
        self,
        job_id: int,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        try:
            with anyio.fail_after(timeout_seconds):
                while True:
                    job = await self._get_upload_job(job_id)
                    status = job["status"]
                    if status == self.SUCCESS_STATUS:
                        return job
                    if status in self.FAILURE_STATUSES:
                        raise BloodhoundError(
                            f"BloodHound ingest job failed with terminal status {status}"
                        )
                    if status not in self.NONTERMINAL_STATUSES:
                        raise BloodhoundError(
                            f"BloodHound ingest job returned unknown status {status}"
                        )
                    await anyio.sleep(self.POLL_INTERVAL_SECONDS)
        except TimeoutError as error:
            raise TimeoutError(
                f"BloodHound ingest did not complete within {timeout_seconds} seconds"
            ) from error

    async def upload_collection_url(
        self,
        collection_url: str,
        file_name: str,
        expected_sha256: Optional[str],
        timeout_seconds: int,
    ) -> dict[str, Any]:
        """Complete one bounded download and shielded ingest-finalization workflow."""
        host, port, request_target = self._validate_collection_url(collection_url)
        self._validate_file_name(file_name)
        self._validate_expected_sha256(expected_sha256)
        self._validate_timeout_seconds(timeout_seconds)

        with tempfile.TemporaryDirectory(prefix="bloodhound-collection-") as temp_dir:
            path = Path(temp_dir) / file_name
            file_size_bytes = await self._download_collection(
                host,
                port,
                request_target,
                path,
                expected_sha256,
            )
            content_type = (
                "application/zip"
                if path.suffix.lower() == ".zip"
                else "application/json"
            )

            # Once BloodHound creates a job, finish its upload and end mutation before
            # honoring MCP cancellation. Polling remains cancellable after finalization.
            with anyio.CancelScope(shield=True):
                job_id = await self._start_upload()
                try:
                    await self._request_file(
                        "POST",
                        f"/api/v2/file-upload/{job_id}",
                        path,
                        content_type,
                    )
                    await self._request_empty(
                        "POST",
                        f"/api/v2/file-upload/{job_id}/end",
                    )
                except BloodhoundError as error:
                    raise BloodhoundUploadJobError(
                        f"BloodHound upload job {job_id} could not be finalized"
                    ) from error

            job = await self._wait_for_ingestion(job_id, timeout_seconds)

        return {
            "job_id": job_id,
            "file_name": file_name,
            "file_size_bytes": file_size_bytes,
            "status": job["status"],
        }
