import json
import pathlib
import re
from os import getenv
from urllib.parse import urljoin

import pytest
import responses
from pytest_mock.plugin import MockerFixture

from tgtg_scanner.models import Config
from tgtg_scanner.tgtg.tgtg_client import (
    API_DISCOVER_ENDPOINT,
    API_FAVORITES_ENDPOINT,
    API_ITEM_ENDPOINT,
    AUTH_BY_EMAIL_ENDPOINT,
    AUTH_BY_REQUEST_PIN_ENDPOINT,
    AUTH_POLLING_ENDPOINT,
    BASE_URL,
    FAVORITE_ITEM_ENDPOINT,
    REFRESH_ENDPOINT,
    USER_AGENTS,
    DataDomeCookieManager,
    TgtgClient,
    TgtgSession,
)



def test_datadome_cookie_is_stored_as_raw_value():
    raw_value = "KN9uEtQ7NJzM3r7ZMhA6ilTrvs6ZOV3NWBWpiVsj3CPGU84a"
    cookie_header_value = f"datadome={raw_value}"

    assert DataDomeCookieManager.cookie_value(cookie_header_value) == raw_value
    assert DataDomeCookieManager.cookie_string(raw_value) == cookie_header_value

    session = TgtgSession(base_url=BASE_URL, datadome_cookie=cookie_header_value)

    assert session.get_datadome_cookie() == raw_value
    assert any(cookie.name == "datadome" and cookie.value == raw_value for cookie in session.cookies)

def test_get_latest_apk_version():
    pattern = re.compile("^[0-9]+.[0-9]+.[0-9]+$")
    apk_version = TgtgClient.get_latest_apk_version()
    assert pattern.match(apk_version)


def test_get_user_agent(mocker: MockerFixture):
    apk_version = "22.11.11"
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value=apk_version,
    )
    client = TgtgClient(email="test@example.com")
    user_agent = client._get_user_agent()
    assert user_agent in [agent.format(apk_version) for agent in USER_AGENTS]


@responses.activate
def test_first_datadome_403_sends_system_notification(mocker: MockerFixture):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.time.sleep", return_value=None)
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgSession.refresh_datadome_cookie",
        return_value="new_datadome_cookie",
    )
    notifications = []
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        system_notification_callback=lambda level, message: notifications.append((level, message)),
    )

    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_ITEM_ENDPOINT),
        json.dumps({"error": "forbidden"}),
        status=403,
    )
    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_ITEM_ENDPOINT),
        json.dumps({"items": []}),
        status=200,
    )

    response = client._post(API_ITEM_ENDPOINT, json={})

    assert response.status_code == 200
    assert notifications == [
        (
            "WARNING",
            f"TGTG API returned HTTP 403 while calling {API_ITEM_ENDPOINT}. This is likely a DataDome/captcha challenge. Refreshing the DataDome cookie and retrying.",
        )
    ]


@responses.activate
def test_tgtg_login_with_mail(mocker: MockerFixture):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.prompt_via_browser",
        return_value="123456",
    )
    client = TgtgClient(email="test@example.com", polling_wait_time=1)
    auth_response_data = {
        "state": "WAIT",
        "polling_id": "009350f7-650a-43d0-ab2c-2ff0676c9626",
    }
    pin_response_data = {
        "access_token": "new_access_token",
        "access_token_ttl_seconds": 172800,
        "refresh_token": "new_refresh_token",
    }
    responses.add(
        responses.POST,
        urljoin(BASE_URL, AUTH_BY_EMAIL_ENDPOINT),
        json.dumps(auth_response_data),
        status=200,
    )
    responses.add(
        responses.POST,
        urljoin(BASE_URL, AUTH_BY_REQUEST_PIN_ENDPOINT),
        json.dumps(pin_response_data),
        status=200,
    )
    client.login()
    assert client.access_token == pin_response_data.get("access_token")
    assert client.refresh_token == pin_response_data.get("refresh_token")
    assert json.loads(responses.calls[1].request.body) == {
        "device_type": client.device_type,
        "email": client.email,
        "request_pin": "123456",
        "request_polling_id": auth_response_data.get("polling_id"),
    }


@responses.activate
def test_tgtg_login_with_token(mocker: MockerFixture):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="old_access_token",
        refresh_token="old_refresh_token",
    )
    response_data = {
        "access_token": "new_access_token",
        "access_token_ttl_seconds": 172800,
        "refresh_token": "new_refresh_token",
    }
    responses.add(
        responses.POST,
        urljoin(BASE_URL, REFRESH_ENDPOINT),
        json.dumps(response_data),
        status=200,
    )
    client.login()
    assert client.access_token == response_data.get("access_token")
    assert client.refresh_token == response_data.get("refresh_token")


@responses.activate
def test_tgtg_get_items_favorites(mocker: MockerFixture, tgtg_item: dict):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.TgtgClient.login", return_value=None)
    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_FAVORITES_ENDPOINT),
        json.dumps({"favourite_items": [tgtg_item], "paging": {"page": 0, "size": 100, "total_elements": 1, "total_pages": 1}}),
        status=200,
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        refresh_token="refresh_token",
    )
    response = client.get_items(favorites_only=True)
    assert response == [tgtg_item]
    request_body = json.loads(responses.calls[0].request.body)
    assert request_body["paging"] == {"page": 0, "size": 100}
    assert "origin" in request_body


@responses.activate
def test_tgtg_get_items_discover(mocker: MockerFixture, tgtg_item: dict):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.TgtgClient.login", return_value=None)
    discover_response = {
        "item_availability_status": "IN_STOCK",
        "buckets": [
            {"bucket_type": "HEADER", "display_type": "NOTHING_NEARBY", "filler_type": "NONE"},
            {"bucket_type": "ITEM", "display_type": "CLASSIC", "filler_type": "NONE", "items": [tgtg_item]},
        ],
    }
    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_DISCOVER_ENDPOINT),
        json.dumps(discover_response),
        status=200,
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        refresh_token="refresh_token",
    )
    response = client.get_items(favorites_only=False, latitude=53.55, longitude=9.99, radius=20)
    assert response == [tgtg_item]
    request_body = json.loads(responses.calls[0].request.body)
    assert request_body["radius"] == 20
    assert request_body["origin"] == {"latitude": 53.55, "longitude": 9.99}


def test_extract_items_from_discover_dedupes(tgtg_item: dict):
    data = {
        "buckets": [
            {"bucket_type": "ITEM", "items": [tgtg_item, tgtg_item]},
            {"bucket_type": "FILTER"},
        ]
    }
    assert TgtgClient._extract_items_from_discover(data) == [tgtg_item]


@responses.activate
def test_tgtg_get_items_discover_filters_ignored_server_radius(mocker: MockerFixture, tgtg_item: dict):
    """Regression test: TGTG's discover/v1/ endpoint doesn't reliably honor
    the requested radius (it can return items far outside it regardless of
    what we ask for). The client must filter client-side so that changing
    the configured radius actually changes the result set."""
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.TgtgClient.login", return_value=None)

    far_item = json.loads(json.dumps(tgtg_item))  # deep copy
    far_item["item"]["item_id"] = "far-away-item"
    far_item["distance"] = 200_000.0  # 200 km - well outside any small radius
    far_item["pickup_location"]["location"] = {"latitude": 48.8566, "longitude": 2.3522}  # Paris

    discover_response = {
        "item_availability_status": "IN_STOCK",
        # Server returns both items regardless of the radius we asked for.
        "buckets": [{"bucket_type": "ITEM", "items": [tgtg_item, far_item]}],
    }
    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_DISCOVER_ENDPOINT),
        json.dumps(discover_response),
        status=200,
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        refresh_token="refresh_token",
    )
    # Small radius: the near item (~6km per fixture) should remain, the
    # 200km-away item should be dropped even though the server returned it.
    small_radius_result = client.get_items(favorites_only=False, latitude=53.55, longitude=9.99, radius=10)
    assert [i["item"]["item_id"] for i in small_radius_result] == [tgtg_item["item"]["item_id"]]

    # Large radius: both items should now be included.
    large_radius_result = client.get_items(favorites_only=False, latitude=53.55, longitude=9.99, radius=500)
    result_ids = {i["item"]["item_id"] for i in large_radius_result}
    assert result_ids == {tgtg_item["item"]["item_id"], "far-away-item"}


@responses.activate
def test_tgtg_get_favorites_uses_discover_fallback(mocker: MockerFixture, tgtg_item: dict):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.TgtgClient.login", return_value=None)
    discover_response = {
        "item_availability_status": "IN_STOCK",
        "buckets": [{"bucket_type": "ITEM", "items": [tgtg_item]}],
    }
    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_DISCOVER_ENDPOINT),
        json.dumps(discover_response),
        status=200,
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        refresh_token="refresh_token",
        use_favorites_endpoint=False,
        discover_latitude=53.55,
        discover_longitude=9.99,
        discover_radius=15,
    )
    response = client.get_favorites()
    assert response == [tgtg_item]
    request_body = json.loads(responses.calls[0].request.body)
    assert request_body["origin"] == {"latitude": 53.55, "longitude": 9.99}
    assert request_body["radius"] == 15


@responses.activate
def test_tgtg_get_item(mocker: MockerFixture, tgtg_item: dict):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.TgtgClient.login", return_value=None)
    item_id = tgtg_item.get("item", {}).get("item_id")
    responses.add(
        responses.POST,
        urljoin(BASE_URL, API_ITEM_ENDPOINT + item_id),
        json.dumps(tgtg_item),
        status=200,
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        refresh_token="refresh_token",
    )
    response = client.get_item(item_id)
    assert response == tgtg_item


@responses.activate
def test_tgtg_set_favorite(mocker: MockerFixture):
    mocker.patch(
        "tgtg_scanner.tgtg.tgtg_client.TgtgClient.get_latest_apk_version",
        return_value="22.11.11",
    )
    mocker.patch("tgtg_scanner.tgtg.tgtg_client.TgtgClient.login", return_value=None)
    item_id = "12345"
    responses.add(
        responses.POST,
        urljoin(BASE_URL, FAVORITE_ITEM_ENDPOINT.format(item_id)),
        json.dumps({"is_favorite": True}),
        status=200,
    )
    client = TgtgClient(
        email="test@example.com",
        access_token="access_token",
        refresh_token="refresh_token",
    )
    client.set_favorite(item_id, True)
    assert json.loads(responses.calls[0].request.body) == {"is_favorite": True}


@pytest.mark.tgtg_api
def test_tgtg_api(item_properties: dict):
    if pathlib.Path("config.ini").is_file():
        config = Config("config.ini")
    else:
        config = Config()

    env_file = getenv("GITHUB_ENV")

    client = TgtgClient(
        email=config.tgtg.username,
        timeout=config.tgtg.timeout,
        access_token_lifetime=config.tgtg.access_token_lifetime,
        max_polling_tries=config.tgtg.max_polling_tries,
        polling_wait_time=config.tgtg.polling_wait_time,
        access_token=config.tgtg.access_token,
        refresh_token=config.tgtg.refresh_token,
        datadome_cookie=config.tgtg.datadome,
    )

    # get credentials and safe tokens to GITHUB_ENV file
    # this enables github workflow to reuse the access_token on sheduled runs
    if env_file:
        credentials = client.get_credentials()
        with open(env_file, "a", encoding="utf-8") as file:
            file.write(f"TGTG_ACCESS_TOKEN={credentials['access_token']}\n")
            file.write(f"TGTG_REFRESH_TOKEN={credentials['refresh_token']}\n")
            file.write(f"TGTG_COOKIE={credentials['datadome_cookie']}\n")

    # Tests
    items = client.get_items(favorites_only=True)
    assert len(items) > 0
    item = items[0]
    item_id = item.get("item", {}).get("item_id")
    for prop in item_properties.get("GLOBAL_PROPERTIES", []):
        assert prop in item
    for prop in item_properties.get("ITEM_PROPERTIES", []):
        assert prop in item.get("item", {})
    for prop in item_properties.get("PRICE_PROPERTIES", []):
        assert prop in item.get("item", {}).get("price_including_taxes")

    client.set_favorite(item_id, False)
    client.set_favorite(item_id, True)

    item = client.get_item(item_id)

    assert item.get("item", {}).get("item_id") == item_id
