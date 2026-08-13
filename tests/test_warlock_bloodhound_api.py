from unittest.mock import MagicMock, Mock, patch

import pytest

from lib.bloodhound_api import (
    BloodhoundBaseClient,
    BloodhoundError,
    CypherClient,
    FileUploadClient,
)


def test_cypher_authority_accepts_identity_without_graph_mutation():
    base_client = Mock()
    base_client.request.return_value = {
        "data": {
            "roles": [
                {
                    "permissions": [
                        {"authority": "graphdb", "name": "Read"},
                        {"authority": "graphdb", "name": "IngestManage"},
                    ]
                }
            ]
        }
    }

    CypherClient(base_client).assert_read_only_query_authority()


def test_cypher_authority_rejects_graph_mutation():
    base_client = Mock()
    base_client.request.return_value = {
        "data": {
            "roles": [
                {
                    "permissions": [
                        {"authority": "graphdb", "name": "Mutate"},
                    ]
                }
            ]
        }
    }

    with pytest.raises(BloodhoundError, match="graphdb/Mutate"):
        CypherClient(base_client).assert_read_only_query_authority()


def test_raw_file_request_hashes_then_streams(tmp_path):
    collection = tmp_path / "collection.zip"
    collection.write_bytes(b"collection-data")
    client = BloodhoundBaseClient(
        domain="bloodhound.example.com",
        token_id="token-id",
        token_key="token-key",
        port=443,
        scheme="https",
    )

    with patch("requests.request") as request:
        response = Mock()
        response.status_code = 202
        request.return_value = response

        client.raw_file_request(
            "POST",
            "/api/v2/file-upload/42",
            collection,
            "application/zip",
        )

    _, kwargs = request.call_args
    assert kwargs["data"].name == str(collection)
    assert kwargs["headers"]["Content-Length"] == str(len(b"collection-data"))
    assert kwargs["headers"]["Signature"]
    assert kwargs["timeout"] == client.UPLOAD_TIMEOUT


def test_collection_file_upload_streams_to_bloodhound(tmp_path):
    collection = tmp_path / "sharphound.zip"
    collection.write_bytes(b"PK\x03\x04fakezip")
    base_client = MagicMock()
    base_client.request.return_value = {"data": {"id": 99}}

    result = FileUploadClient(base_client).upload_collection_file(str(collection))

    assert result["job_id"] == 99
    assert result["status"] == "upload_complete"
    base_client.raw_file_request.assert_called_once_with(
        "POST",
        "/api/v2/file-upload/99",
        path=collection,
        content_type="application/zip",
    )
    base_client.raw_request.assert_called_once_with(
        "POST",
        "/api/v2/file-upload/99/end",
    )
