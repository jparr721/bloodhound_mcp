import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest
from mcp.server.fastmcp.exceptions import ToolError

import main
from lib.bloodhound_api import BloodhoundConnectionError, BloodhoundError


def test_upload_collection_returns_completed_ingestion():
    expected = {
        "job_id": 42,
        "file_name": "sharphound.zip",
        "file_size_bytes": 128,
        "status": 2,
    }
    with patch("main.bloodhound_api") as bloodhound_api:
        bloodhound_api.file_upload.upload_collection_url_async = AsyncMock(
            return_value=expected
        )
        result = json.loads(
            asyncio.run(
                main.upload_collection(
                    collection_url=(
                        "https://api.example.com/api/mcp/bloodhound/collection"
                        "?capability=secret"
                    ),
                    file_name="sharphound.zip",
                )
            )
        )

    assert result["data"] == expected
    assert "secret" not in json.dumps(result)


def test_upload_collection_sanitizes_connection_errors():
    with patch("main.bloodhound_api") as bloodhound_api:
        bloodhound_api.file_upload.upload_collection_url_async = AsyncMock(
            side_effect=BloodhoundConnectionError(
                "request failed for capability=secret"
            )
        )
        with pytest.raises(ToolError) as error:
            asyncio.run(
                main.upload_collection(
                    collection_url=(
                        "https://api.example.com/api/mcp/bloodhound/collection"
                        "?capability=secret"
                    ),
                    file_name="sharphound.zip",
                )
            )

    assert str(error.value) == "Collection upload connection failed"
    assert "secret" not in str(error.value)


def test_upload_collection_reports_terminal_ingestion_failure():
    with patch("main.bloodhound_api") as bloodhound_api:
        bloodhound_api.file_upload.upload_collection_url_async = AsyncMock(
            side_effect=BloodhoundError(
                "BloodHound ingest job failed with terminal status 5"
            )
        )
        with pytest.raises(ToolError, match="terminal status 5"):
            asyncio.run(
                main.upload_collection(
                    collection_url=(
                        "https://api.example.com/api/mcp/bloodhound/collection"
                        "?capability=secret"
                    ),
                    file_name="sharphound.zip",
                )
            )
