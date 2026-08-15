# Copied and modified from https://github.com/ahivert/tgtg-python

import html
import json
import logging
import random
import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable
from urllib.parse import parse_qs, quote, urljoin, urlparse, urlsplit

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException, RetryError
from urllib3.util import Retry

from tgtg_scanner.errors import (
    TgtgAPIError,
    TgtgConfigurationError,
    TgtgLoginError,
    TgtgPollingError,
)

log = logging.getLogger("tgtg")
BASE_URL = "https://api.toogoodtogo.com/api/"
API_ITEM_ENDPOINT = "item/v9/"
API_FAVORITES_ENDPOINT = "item/v9/favorites"
API_DISCOVER_ENDPOINT = "discover/v1/"
FAVORITE_ITEM_ENDPOINT = "user/favorite/v1/{}/update"
AUTH_BY_EMAIL_ENDPOINT = "auth/v5/authByEmail"
AUTH_BY_REQUEST_PIN_ENDPOINT = "auth/v5/authByRequestPin"
AUTH_POLLING_ENDPOINT = "auth/v5/authByRequestPollingId"
SIGNUP_BY_EMAIL_ENDPOINT = "auth/v5/signUpByEmail"
REFRESH_ENDPOINT = "token/v1/refresh"
ACTIVE_ORDER_ENDPOINT = "order/v8/active"
INACTIVE_ORDER_ENDPOINT = "order/v8/inactive"
CREATE_ORDER_ENDPOINT = "order/v8/create/"
ABORT_ORDER_ENDPOINT = "order/v8/{}/abort"
ORDER_STATUS_ENDPOINT = "order/v8/{}/status"
MANUFACTURERITEM_ENDPOINT = "manufactureritem/v2/"
# Buckets requested from the discover/v1/ endpoint. This mirrors what the
# official app requests so the response reliably includes an "ITEM" bucket
# with the actual list of nearby magic bags.
DISCOVER_SUPPORTED_BUCKETS = [
    {
        "type": "ACTION",
        "display_types": [
            "RATE_ORDER",
            "MANUFACTURER",
            "STORE_REFERRAL",
            "DELIVERY_TAB",
            "LOYALTY_CARD_BANNER",
            "RECIPE_GENERATOR",
        ],
    },
    {
        "type": "HEADER",
        "display_types": [
            "SOLD_OUT",
            "ALMOST_SOLD_OUT",
            "NOTHING_NEARBY",
            "NOT_LIVE_HERE",
            "FILTERS_NO_RESULT",
        ],
    },
    {
        "type": "ITEM",
        "display_types": [
            "FLASH_SALES",
            "CATEGORY",
            "CLASSIC",
            "FAVORITES",
            "RECOMMENDATIONS",
            "MANUFACTURER",
            "DELIVERY_TAB",
        ],
    },
    {
        "type": "FILTER",
        "display_types": ["QUICK_FILTERS"],
    },
]
# Known discover/v1/ quick-filter ids, as returned in the response's
# FILTER/QUICK_FILTERS bucket. Not exhaustive/enforced - TGTG may add more
# over time - but useful for validating/documenting the config option.
DISCOVER_QUICK_FILTERS = [
    "MEALS",
    "BREAD_PASTRIES",
    "GROCERIES",
    "FLOWERS",
    "PET_FOOD",
    "VEGETARIAN",
    "VEGAN",
]
DATADOME_SDK_ENDPOINT = "https://api-sdk.datadome.co/sdk/"
USER_AGENTS = [
    "TGTG/{} Dalvik/2.1.0 (Linux; U; Android 14; Pixel 7 Pro Build/UQ1A.240105.004)",
]
DEFAULT_ACCESS_TOKEN_LIFETIME = 3600 * 4  # 4 hours
DEFAULT_MAX_POLLING_TRIES = 24  # 24 * POLLING_WAIT_TIME = 2 minutes
DEFAULT_POLLING_WAIT_TIME = 5  # Seconds
DEFAULT_MIN_TIME_BETWEEN_REQUESTS = 0  # Seconds; disabled by default, HTTP 429 handling does adaptive backoff
DEFAULT_RATE_LIMIT_WAIT_TIME = 60  # Seconds
DEFAULT_MAX_RATE_LIMIT_WAIT_TIME = 15 * 60  # Seconds
DEFAULT_NETWORK_ERROR_WAIT_TIME = 60  # Seconds
DEFAULT_APK_VERSION = "24.11.0"
DEFAULT_DISCOVER_RADIUS = 20  # km; used for the discover/v1/ fallback scan

APK_RE_SCRIPT = re.compile(r"AF_initDataCallback\({key:\s*'ds:5'.*?data:([\s\S]*?), sideChannel:.+<\/script")


@dataclass
class DataDomeConfig:
    """Android device values used to generate a DataDome SDK cookie."""

    device_model: str = "Pixel 7 Pro"
    device_product: str = "Pixel 7 Pro"
    manufacturer: str = "Google"
    device: str = "cheetah"
    hardware: str = "GS201"
    fingerprint: str = "google/cheetah/cheetah:14/UQ1A.240105.004/10814564:user/release-keys"
    os_version: str = "14"
    os_name: str = "UPSIDE_DOWN_CAKE"
    os_release: str = "34"
    screen_x: str = "1440"
    screen_y: str = "3120"
    screen_density: str = "3.5"
    camera_info: str = '{"auth":"true", "info":"{\\"front\\":\\"2000x1500\\",\\"back\\":\\"5472x3648\\"}"}'
    tags: str = "release-keys"


class DataDomeCookieManager:
    """Fetches and normalizes DataDome cookies using an Android SDK-like request."""

    def __init__(
        self,
        base_url: str,
        timeout: int | None = None,
        proxies: dict | None = None,
        apk_version: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        self.base_url = base_url
        self.timeout = timeout or 30
        self.proxies = proxies
        self.apk_version = apk_version or DEFAULT_APK_VERSION
        self.user_agent = user_agent or USER_AGENTS[0].format(self.apk_version)
        self.config = DataDomeConfig()

    @staticmethod
    def normalize_cookie(cookie: str | None) -> tuple[str | None, str | None]:
        if not cookie:
            return None, None
        cookie = cookie.strip().split(";", 1)[0].strip()
        if not cookie:
            return None, None
        if "=" in cookie:
            name, value = cookie.split("=", 1)
            return name.strip() or "datadome", value.strip() or None
        return "datadome", cookie

    @staticmethod
    def cookie_value(cookie: str | None) -> str | None:
        _name, value = DataDomeCookieManager.normalize_cookie(cookie)
        return value

    @staticmethod
    def cookie_string(cookie: str | None) -> str | None:
        name, value = DataDomeCookieManager.normalize_cookie(cookie)
        if not name or not value:
            return None
        return f"{name}={value}"

    def fetch(self, original_request: str) -> str | None:
        """Fetch a fresh DataDome cookie and return only the raw cookie value."""
        try:
            request_url = original_request if original_request.startswith("http") else urljoin(self.base_url, original_request)
            timestamp = int(time.time() * 1000)
            data = {
                "cid": uuid.uuid4().hex[:64],
                "ddk": "1D42C2CA6131C526E09F294FE96F94",
                "request": quote(request_url, safe=""),
                "ua": self.user_agent,
                "events": f"[%7B%22id%22:1,%22message%22:%22response%20validation%22,%22source%22:%22sdk%22,%22date%22:{timestamp}%7D]",
                "inte": "android-java-okhttp",
                "ddv": "3.0.4",
                "ddvc": self.apk_version,
                "os": "Android",
                "osr": self.config.os_version,
                "osn": self.config.os_name,
                "osv": self.config.os_release,
                "screen_x": self.config.screen_x,
                "screen_y": self.config.screen_y,
                "screen_d": self.config.screen_density,
                "camera": self.config.camera_info,
                "mdl": self.config.device_model,
                "prd": self.config.device_product,
                "mnf": self.config.manufacturer,
                "dev": self.config.device,
                "hrd": self.config.hardware,
                "fgp": self.config.fingerprint,
                "tgs": self.config.tags,
                "d_ifv": uuid.uuid4().hex,
            }
            response = requests.post(
                DATADOME_SDK_ENDPOINT,
                data=data,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": "okhttp/5.1.0",
                },
                timeout=self.timeout,
                proxies=self.proxies,
            )
            if response.status_code != HTTPStatus.OK:
                log.warning("DataDome SDK returned HTTP %s", response.status_code)
                return None
            cookie_value = self.cookie_value(response.json().get("cookie"))
            if cookie_value:
                log.info("DataDome cookie generated successfully")
                return cookie_value
            log.warning("DataDome SDK response did not contain a cookie")
        except Exception as exc:
            log.warning("Failed to fetch DataDome cookie: %s", exc)
        return None


class TgtgSession(requests.Session):
    # Keep urllib3 retries for transport-level failures only. HTTP status handling,
    # especially 429, must stay in TgtgClient so the scanner can wait, log and keep
    # Telegram running instead of crashing with requests.exceptions.RetryError.
    http_adapter = HTTPAdapter(
        max_retries=Retry(
            total=3,
            connect=3,
            read=3,
            status=0,
            allowed_methods=["GET", "POST"],
            backoff_factor=1,
            raise_on_status=False,
        )
    )

    def __init__(
        self,
        user_agent: str | None = None,
        apk_version: str | None = None,
        language: str = "en-UK",
        timeout: int | None = None,
        proxies: dict | None = None,
        base_url: str = BASE_URL,
        datadome_cookie: str | None = None,
        correlation_id: str | None = None,
        *args,
        **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.mount("https://", self.http_adapter)
        self.mount("http://", self.http_adapter)
        self.last_api_request: datetime | None = None
        self._datadome_cache_cookie: str | None = None
        self._datadome_cache_expires_at: float | None = None
        self._datadome_cache_duration_s: int = 5 * 60  # 5 minutes
        self.correlation_id = correlation_id or str(uuid.uuid4())
        self.headers = {
            "Accept-Language": language,
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
            "Accept-Encoding": "gzip",
            "x-correlation-id": self.correlation_id,
        }
        self.apk_version = apk_version or DEFAULT_APK_VERSION
        self.user_agent = user_agent or USER_AGENTS[0].format(self.apk_version)
        self.headers["User-Agent"] = self.user_agent
        self.timeout = timeout
        if proxies:
            self.proxies = proxies
        self._base_url = base_url
        self.datadome_manager = DataDomeCookieManager(
            base_url=base_url,
            timeout=timeout,
            proxies=proxies,
            apk_version=self.apk_version,
            user_agent=self.user_agent,
        )
        if datadome_cookie:
            self._set_datadome_cookie(datadome_cookie)

    def send(self, request: requests.PreparedRequest, *args, **kwargs) -> requests.Response:
        if self.last_api_request and DEFAULT_MIN_TIME_BETWEEN_REQUESTS > 0:
            elapsed = (datetime.now() - self.last_api_request).total_seconds()
            wait = max(0, DEFAULT_MIN_TIME_BETWEEN_REQUESTS - elapsed)
            if wait > 0:
                log.debug("Waiting %.1f seconds before the next TGTG API request.", wait)
                time.sleep(wait)

        response = super().send(request, *args, **kwargs)
        self.last_api_request = datetime.now()
        return response

    def post(self, *args, access_token: str | None = None, **kwargs) -> requests.Response:
        if "headers" not in kwargs:
            kwargs["headers"] = self.headers
        if access_token:
            kwargs["headers"]["authorization"] = f"Bearer {access_token}"
        return super().post(*args, **kwargs)

    def request(self, method, url, **kwargs):
        for key in ["timeout", "proxies"]:
            val = kwargs.get(key)
            if val is None and hasattr(self, key):
                kwargs[key] = getattr(self, key)
        # Ensure DataDome cookie exists BEFORE request gets prepared (so Cookie header includes it)
        try:
            self._ensure_datadome_cookie_for_url(url, headers=kwargs.get("headers"))
        except Exception as e:
            log.debug("DataDome auto-fetch failed (continuing without): %s", e)
        return super().request(method, url, **kwargs)

    def _ensure_datadome_cookie_for_url(self, url: str, headers: dict | None = None) -> None:
        if self._request_already_has_datadome(headers):
            return
        if self._datadome_cache_valid() or self._has_datadome_cookie():
            return
        cookie = self.datadome_manager.fetch(url)
        if cookie:
            self._set_datadome_cookie(cookie)

    @staticmethod
    def _request_already_has_datadome(headers: dict | None = None) -> bool:
        if not headers:
            return False
        cookie_header = headers.get("Cookie") or headers.get("cookie")
        return bool(cookie_header and "datadome=" in cookie_header)

    def _datadome_cache_valid(self) -> bool:
        return bool(
            self._datadome_cache_cookie
            and self._datadome_cache_expires_at
            and time.time() < self._datadome_cache_expires_at
        )

    def _has_datadome_cookie(self) -> bool:
        return any(cookie.name.lower() == "datadome" for cookie in self.cookies)

    def _set_datadome_cookie(self, cookie: str) -> None:
        name, value = DataDomeCookieManager.normalize_cookie(cookie)
        if not name or not value:
            return
        domain = urlsplit(self._base_url).hostname
        if domain and domain != "localhost":
            domain = f".{domain}"
        for old_cookie in [old for old in self.cookies if old.name.lower() == name.lower()]:
            self.cookies.clear(domain=old_cookie.domain, path=old_cookie.path, name=old_cookie.name)
        self.cookies.set(name, value, domain=domain, path="/", secure=True)
        self._datadome_cache_cookie = value
        self._datadome_cache_expires_at = time.time() + self._datadome_cache_duration_s

    def get_datadome_cookie(self) -> str | None:
        if self._datadome_cache_cookie:
            return self._datadome_cache_cookie
        for cookie in self.cookies:
            if cookie.name.lower() == "datadome" and cookie.value:
                self._datadome_cache_cookie = cookie.value
                self._datadome_cache_expires_at = time.time() + self._datadome_cache_duration_s
                return self._datadome_cache_cookie
        return None

    def invalidate_datadome_cache(self) -> None:
        self._datadome_cache_cookie = None
        self._datadome_cache_expires_at = None
        for cookie in [old for old in self.cookies if old.name.lower() == "datadome"]:
            self.cookies.clear(domain=cookie.domain, path=cookie.path, name=cookie.name)

    def refresh_datadome_cookie(self, request_url: str) -> str | None:
        self.invalidate_datadome_cache()
        cookie = self.datadome_manager.fetch(request_url)
        if cookie:
            self._set_datadome_cookie(cookie)
        return cookie


class TgtgClient:
    def __init__(
        self,
        base_url=BASE_URL,
        email=None,
        access_token=None,
        refresh_token=None,
        datadome_cookie=None,
        apk_version=None,
        user_agent=None,
        language="en-GB",
        proxies=None,
        timeout=None,
        port=0,
        access_token_lifetime=DEFAULT_ACCESS_TOKEN_LIFETIME,
        max_polling_tries=DEFAULT_MAX_POLLING_TRIES,
        polling_wait_time=DEFAULT_POLLING_WAIT_TIME,
        device_type="ANDROID",
        pin_callback: Callable[[], str] | None = None,
        system_notification_callback: Callable[[str, str], None] | None = None,
        use_favorites_endpoint: bool = True,
        discover_latitude: float | None = None,
        discover_longitude: float | None = None,
        discover_radius: int = DEFAULT_DISCOVER_RADIUS,
        discover_filters: list[str] | None = None,
        discover_bucket_display_types: list[str] | None = None,
    ):
        if base_url != BASE_URL:
            log.warning("Using custom tgtg base url: %s", base_url)

        self.base_url = base_url

        self.email = email
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.datadome_cookie = datadome_cookie

        self.last_time_token_refreshed = None
        self.access_token_lifetime = access_token_lifetime
        self.max_polling_tries = max_polling_tries
        self.polling_wait_time = polling_wait_time

        self.device_type = device_type
        self.apk_version = apk_version
        self.fixed_user_agent = user_agent
        self.user_agent = user_agent
        self.language = language
        self.proxies = proxies
        self.timeout = timeout
        self.session = None
        self.port = port
        self.pin_callback = pin_callback
        self.system_notification_callback = system_notification_callback
        self.correlation_id = str(uuid.uuid4())

        # The item/v9/favorites endpoint is sometimes broken/unavailable on
        # TGTG's side. When disabled, get_favorites() falls back to scanning
        # for items near the configured location using discover/v1/ instead.
        self.use_favorites_endpoint = use_favorites_endpoint
        self.discover_latitude = discover_latitude
        self.discover_longitude = discover_longitude
        self.discover_radius = discover_radius
        self.discover_filters = discover_filters or []
        for filter_id in self.discover_filters:
            if filter_id not in DISCOVER_QUICK_FILTERS:
                log.warning(
                    "Unknown discover quick-filter '%s'. Known filters: %s. "
                    "Sending it to TGTG anyway - it will just be ignored if invalid.",
                    filter_id,
                    ", ".join(DISCOVER_QUICK_FILTERS),
                )
        self.discover_bucket_display_types = discover_bucket_display_types or []

        self.captcha_error_count = 0
        self.rate_limit_error_count = 0
        self.network_error_count = 0
        self.transient_api_error_count = 0

    def __del__(self) -> None:
        if self.session:
            self.session.close()

    def _get_url(self, path) -> str:
        return urljoin(self.base_url, path)

    def _create_session(self) -> TgtgSession:
        if not self.user_agent:
            self.user_agent = self._get_user_agent()
        return TgtgSession(
            self.user_agent,
            self.apk_version,
            self.language,
            self.timeout,
            self.proxies,
            self.base_url,
            self.datadome_cookie,
            self.correlation_id,
        )

    def get_credentials(self) -> dict:
        """Returns current tgtg api credentials.

        Returns:
            dict: Dictionary containing access token, refresh token and user id

        """
        self.login()
        return {
            "email": self.email,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "datadome_cookie": self.datadome_cookie,
        }

    def _post(self, path, *, notify_recovery: bool = True, **kwargs) -> requests.Response:
        if not self.session:
            self.session = self._create_session()
        try:
            response = self.session.post(
                self._get_url(path),
                access_token=self.access_token,
                **kwargs,
            )
        except RetryError as exc:
            return self._handle_retry_error(path, exc, **kwargs)
        except RequestException as exc:
            return self._handle_network_error(path, exc, **kwargs)

        self.datadome_cookie = self.session.get_datadome_cookie()
        if response.status_code in (HTTPStatus.OK, HTTPStatus.ACCEPTED):
            self.captcha_error_count = 0
            self.rate_limit_error_count = 0
            self.network_error_count = 0
            self.transient_api_error_count = 0
            return response
        if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
            return self._handle_rate_limit(path, response, **kwargs)
        if response.status_code in (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            HTTPStatus.BAD_GATEWAY,
            HTTPStatus.SERVICE_UNAVAILABLE,
            HTTPStatus.GATEWAY_TIMEOUT,
        ):
            return self._handle_transient_api_error(path, response, **kwargs)
        # Status Code == 403
        # --> Blocked due to rate limit / wrong user_agent.
        # 1. Try: Get latest APK Version from google
        # 2. Try: Reset session
        # 3. Try: Delete datadome cookie and reset session
        # 5. Try: Sleep 5 minutes, and reset session
        if response.status_code == 403:
            log.debug("Captcha Error 403!")
            self.captcha_error_count += 1
            if self.captcha_error_count == 1:
                message = f"TGTG API returned HTTP 403 while calling {path}. This is likely a DataDome/captcha challenge. Refreshing the DataDome cookie and retrying."
                self._notify_system("WARNING", message)
                log.warning(message, extra={"telegram_notified": bool(self.system_notification_callback)})
            # If DataDome blocked us, fetch a fresh SDK cookie before retrying.
            if self.session:
                new_cookie = self.session.refresh_datadome_cookie(self._get_url(path))
                if new_cookie:
                    self.datadome_cookie = new_cookie
                time.sleep(0.5)
            if self.captcha_error_count == 1:
                self.user_agent = self._get_user_agent()
            elif self.captcha_error_count == 2:
                self.session = self._create_session()
            elif self.captcha_error_count == 3:
                self.datadome_cookie = None
                self.session = self._create_session()
            elif self.captcha_error_count >= 5:
                message = "Too many DataDome/captcha errors. Waiting 5 minutes before retrying."
                self._notify_system("WARNING", message)
                log.warning(message, extra={"telegram_notified": bool(self.system_notification_callback)})
                time.sleep(5 * 1)
                log.info("Retrying ...")
                self.captcha_error_count = 0
                self.session = self._create_session()
                time.sleep(3)
                retry_response = self._post(path, notify_recovery=False, **kwargs)
                if notify_recovery and retry_response.status_code in (HTTPStatus.OK, HTTPStatus.ACCEPTED):
                    recovery_message = f"TGTG API recovered after the DataDome/captcha cooldown while calling {path}."
                    log.info(recovery_message, extra={"telegram_notified": bool(self.system_notification_callback)})
                    self._notify_system("INFO", recovery_message)
                return retry_response
            time.sleep(3)
            return self._post(path, notify_recovery=notify_recovery, **kwargs)
        raise TgtgAPIError(response.status_code, response.content)

    def _notify_system(self, level: str, message: str) -> None:
        if self.system_notification_callback is None:
            return
        try:
            self.system_notification_callback(level, message)
        except Exception as exc:
            log.debug("System notification callback failed: %s", exc)

    def _handle_retry_error(self, path: str, exc: RetryError, **kwargs) -> requests.Response:
        self.rate_limit_error_count += 1
        wait_time = self._rate_limit_wait_time(None)
        message = (
            f"TGTG request retry limit reached for {path}: {exc}. "
            f"Waiting {wait_time} seconds before retrying. The scanner and Telegram bot will stay running."
        )
        log.warning(message, extra={"telegram_notified": bool(self.system_notification_callback)})
        self._notify_system("WARNING", message)
        self.session = self._create_session()
        time.sleep(wait_time)
        return self._post(path, **kwargs)

    def _handle_network_error(self, path: str, exc: RequestException, **kwargs) -> requests.Response:
        self.network_error_count += 1
        wait_time = min(DEFAULT_NETWORK_ERROR_WAIT_TIME * (2 ** min(self.network_error_count - 1, 4)), DEFAULT_MAX_RATE_LIMIT_WAIT_TIME)
        wait_time = int(wait_time + random.uniform(0, 10))
        message = (
            f"TGTG network error while calling {path}: {exc}. "
            f"Waiting {wait_time} seconds before retrying. The scanner and Telegram bot will stay running."
        )
        log.warning(message, extra={"telegram_notified": bool(self.system_notification_callback)})
        self._notify_system("WARNING", message)
        self.session = self._create_session()
        time.sleep(wait_time)
        return self._post(path, **kwargs)

    def _handle_rate_limit(self, path: str, response: requests.Response, **kwargs) -> requests.Response:
        self.rate_limit_error_count += 1
        wait_time = self._rate_limit_wait_time(response)
        message = (
            f"TGTG API returned HTTP 429 for {path}. "
            f"Waiting {wait_time} seconds before retrying. The scanner and Telegram bot will stay running."
        )
        log.warning(message, extra={"telegram_notified": bool(self.system_notification_callback)})
        self._notify_system("WARNING", message)
        time.sleep(wait_time)
        return self._post(path, **kwargs)

    def _handle_transient_api_error(self, path: str, response: requests.Response, **kwargs) -> requests.Response:
        self.transient_api_error_count += 1
        retry_after = self._retry_after_seconds(response)
        if retry_after is not None:
            wait_time = max(10, min(retry_after, DEFAULT_MAX_RATE_LIMIT_WAIT_TIME))
        else:
            wait_time = min(
                DEFAULT_NETWORK_ERROR_WAIT_TIME * (2 ** min(self.transient_api_error_count - 1, 4)),
                DEFAULT_MAX_RATE_LIMIT_WAIT_TIME,
            )
            wait_time = int(wait_time + random.uniform(0, 10))
        message = (
            f"TGTG API returned HTTP {response.status_code} for {path}. "
            f"Waiting {wait_time} seconds before retrying. The scanner and Telegram bot will stay running."
        )
        log.warning(message, extra={"telegram_notified": bool(self.system_notification_callback)})
        self._notify_system("WARNING", message)
        self.session = self._create_session()
        time.sleep(wait_time)
        return self._post(path, **kwargs)

    def _rate_limit_wait_time(self, response: requests.Response | None) -> int:
        retry_after = self._retry_after_seconds(response) if response is not None else None
        if retry_after is not None:
            return max(10, min(retry_after, DEFAULT_MAX_RATE_LIMIT_WAIT_TIME))
        exponential_wait = DEFAULT_RATE_LIMIT_WAIT_TIME * (2 ** min(self.rate_limit_error_count - 1, 4))
        return int(min(exponential_wait, DEFAULT_MAX_RATE_LIMIT_WAIT_TIME) + random.uniform(0, 10))

    @staticmethod
    def _retry_after_seconds(response: requests.Response | None) -> int | None:
        if response is None:
            return None
        retry_after = response.headers.get("Retry-After")
        if not retry_after:
            return None
        retry_after = retry_after.strip()
        if retry_after.isdigit():
            return int(retry_after)
        try:
            retry_at = parsedate_to_datetime(retry_after)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(0, int((retry_at - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError):
            return None

    def _get_user_agent(self) -> str:
        if self.fixed_user_agent:
            return self.fixed_user_agent
        version = DEFAULT_APK_VERSION
        if self.apk_version is None:
            try:
                version = self.get_latest_apk_version()
            except Exception:
                log.warning("Failed to get latest APK version!")
        else:
            version = self.apk_version
        self.apk_version = version
        log.debug("Using APK version %s.", version)
        return random.choice(USER_AGENTS).format(version)

    @staticmethod
    def get_latest_apk_version() -> str:
        """Returns latest APK version of the official Android TGTG App.

        Returns:
            str: APK Version string

        """
        response = requests.get(
            "https://play.google.com/store/apps/details?id=com.app.tgtg&hl=en&gl=US",
            timeout=30,
        )
        match = APK_RE_SCRIPT.search(response.text)
        if not match:
            raise TgtgAPIError("Failed to get latest APK version from Google Play Store.")
        data = json.loads(match.group(1))
        return data[1][2][140][0][0][0]

    @property
    def _already_logged(self) -> bool:
        return bool(self.access_token and self.refresh_token)

    def _refresh_token(self) -> None:
        if (
            self.last_time_token_refreshed
            and (datetime.now() - self.last_time_token_refreshed).seconds <= self.access_token_lifetime
        ):
            return
        response = self._post(REFRESH_ENDPOINT, json={"refresh_token": self.refresh_token})
        self.access_token = response.json().get("access_token")
        self.refresh_token = response.json().get("refresh_token")
        self.last_time_token_refreshed = datetime.now()

    def login(self) -> None:
        if not (self.email or self.access_token and self.refresh_token):
            raise TgtgConfigurationError("You must provide at least email or access_token and refresh_token")
        if self._already_logged:
            self._refresh_token()
        else:
            log.info("Starting login process ...")
            response = self._post(
                AUTH_BY_EMAIL_ENDPOINT,
                json={
                    "device_type": self.device_type,
                    "email": self.email,
                },
            )
            first_login_response = response.json()
            if first_login_response["state"] == "TERMS":
                raise TgtgPollingError(
                    f"This email {self.email} is not linked to a tgtg account. Please signup with this email first."
                )
            if first_login_response.get("state") == "WAIT":
                pin = prompt_via_browser(
                    "Paste your TGTG PIN:",
                    title="TGTG PIN Input",
                    port=self.port,
                    pin_callback=self.pin_callback,
                )
                self.start_polling(first_login_response.get("polling_id"), pin)
            else:
                raise TgtgLoginError(response.status_code, response.content)

    def auth_by_request_pin(self, polling_id: str, pin: str) -> None:
        """Finish login using numeric code (PIN) from email, via authByRequestPin.

        Mirrors node-toogoodtogo-watcher PR #282 behavior. :contentReference[oaicite:11]{index=11}
        """
        response = self._post(
            AUTH_BY_REQUEST_PIN_ENDPOINT,
            json={
                "device_type": self.device_type,
                "email": self.email,
                "request_pin": pin,
                "request_polling_id": polling_id,
            },
        )
        if response.status_code == HTTPStatus.OK:
            log.info("Logged in (PIN)!")
            login_response = response.json()
            self.access_token = login_response.get("access_token")
            self.refresh_token = login_response.get("refresh_token")
            self.last_time_token_refreshed = datetime.now()
            return
        raise TgtgLoginError(response.status_code, response.content)

    def start_polling(self, polling_id: str, request_pin: str | None = None) -> None:
        # If a pin is provided, do a single authByRequestPin call instead of polling.
        if request_pin:
            return self.auth_by_request_pin(polling_id, request_pin)
        for _ in range(self.max_polling_tries):
            response = self._post(
                AUTH_POLLING_ENDPOINT,
                json={
                    "device_type": self.device_type,
                    "email": self.email,
                    "request_polling_id": polling_id,
                },
            )
            if response.status_code == HTTPStatus.ACCEPTED:
                log.warning(
                    "Check your mailbox on PC to continue... (Mailbox on mobile won't work, if you have installed tgtg app.)"
                )
                time.sleep(self.polling_wait_time)
                continue
            if response.status_code == HTTPStatus.OK:
                log.info("Logged in!")
                login_response = response.json()
                self.access_token = login_response.get("access_token")
                self.refresh_token = login_response.get("refresh_token")
                self.last_time_token_refreshed = datetime.now()
                return
        raise TgtgPollingError("Max polling retries reached. Try again.")

    def get_items(
        self,
        *,
        latitude=0.0,
        longitude=0.0,
        radius=DEFAULT_DISCOVER_RADIUS,
        page_size=100,
        page=0,
        favorites_only=True,
        filters=None,
        bucket_display_types=None,
    ) -> list[dict]:
        """Retrieves a list of items, either from the favorites list or by
        scanning a location with the discover feed.

        TGTG split the old unified item search into two separate endpoints:
        - item/v9/favorites: a paged list of the account's favorite items.
          Only supports origin + paging, no other filters.
        - discover/v1/: a bucketed feed of items around a given location and
          radius. Only supports origin + radius + quick-filter ids.

        Args:
            latitude (float, optional): Latitude used as search origin.
                                        Defaults to 0.0.
            longitude (float, optional): Longitude used as search origin.
                                         Defaults to 0.0.
            radius (int, optional): Search radius in kilometers. Only used
                                    when favorites_only is False. Defaults to
                                    DEFAULT_DISCOVER_RADIUS.
            page_size (int, optional): Number of items per page. Only used
                                       when favorites_only is True. Defaults
                                       to 100.
            page (int, optional): Zero-based page number. Only used when
                                  favorites_only is True. Defaults to 0.
            favorites_only (bool, optional): If True, queries the favorites
                                             endpoint. If False, scans nearby
                                             items using the discover feed.
                                             Defaults to True.
            filters (list[str] | None, optional): Quick-filter ids to send to
                                                   TGTG, applied server-side to
                                                   the discover feed (e.g.
                                                   "MEALS", "VEGAN"). Ignored
                                                   when favorites_only is
                                                   True. Defaults to None.
            bucket_display_types (list[str] | None, optional): If set, only
                                                                items from
                                                                "ITEM" buckets
                                                                whose
                                                                display_type is
                                                                in this list
                                                                are kept (e.g.
                                                                ["FAVORITES"]
                                                                to only keep
                                                                items from the
                                                                ITEM/FAVORITES
                                                                bucket). This
                                                                filtering
                                                                happens
                                                                client-side, on
                                                                the response
                                                                TGTG already
                                                                sent - it does
                                                                not change what
                                                                is requested.
                                                                None (default)
                                                                keeps items
                                                                from every ITEM
                                                                bucket. Ignored
                                                                when
                                                                favorites_only
                                                                is True.

        Returns:
            list[dict]: List of items.

        """
        self.login()
        if favorites_only:
            data = {
                "origin": {"latitude": latitude, "longitude": longitude},
                "paging": {"page": page, "size": page_size},
            }
            log.debug(
                "POST %s with origin=(%s, %s) paging=%s",
                API_FAVORITES_ENDPOINT,
                latitude,
                longitude,
                data["paging"],
            )
            response = self._post(API_FAVORITES_ENDPOINT, json=data)
            body = response.json()
            self._log_raw_response(API_FAVORITES_ENDPOINT, response, body)
            favourite_items = body.get("favourite_items", [])
            paging = body.get("paging", {})
            log.debug(
                "%s -> %d favourite_items (paging=%s)",
                API_FAVORITES_ENDPOINT,
                len(favourite_items),
                paging,
            )
            return favourite_items

        data = {
            "origin": {"latitude": latitude, "longitude": longitude},
            "radius": radius,
            "supported_buckets": DISCOVER_SUPPORTED_BUCKETS,
            "experimental_group": "DEFAULT",
            "debug_mode": False,
            "is_gps": False,
            "origin_updated": False,
            "filters": filters or [],
            "crm_campaign": {},
        }
        log.debug(
            "POST %s with origin=(%s, %s) radius=%s km",
            API_DISCOVER_ENDPOINT,
            latitude,
            longitude,
            radius,
        )
        response = self._post(API_DISCOVER_ENDPOINT, json=data)
        body = response.json()
        self._log_raw_response(API_DISCOVER_ENDPOINT, response, body)
        items = self._extract_items_from_discover(body, bucket_display_types=bucket_display_types)
        if bucket_display_types:
            all_items = self._extract_items_from_discover(body)
            log.debug(
                "%s -> %s (%d items in response, %d kept after restricting to bucket display_types=%s)",
                API_DISCOVER_ENDPOINT,
                self._summarize_discover_buckets(body),
                len(all_items),
                len(items),
                bucket_display_types,
            )
        else:
            log.debug(
                "%s -> %s (%d items extracted)",
                API_DISCOVER_ENDPOINT,
                self._summarize_discover_buckets(body),
                len(items),
            )
        return items

    @staticmethod
    def _log_raw_response(endpoint: str, response: requests.Response, body: dict) -> None:
        """Logs the raw response received from the server, for debugging.

        Only formats/logs the (potentially large) response body if DEBUG
        logging is actually enabled, to avoid wasting cycles otherwise.

        Args:
            endpoint (str): Endpoint the response came from.
            response (requests.Response): The raw HTTP response.
            body (dict): The parsed JSON response body.

        """
        if not log.isEnabledFor(logging.DEBUG):
            return
        log.debug(
            "%s response [%s]: %s",
            endpoint,
            response.status_code,
            json.dumps(body, ensure_ascii=False),
        )

    @staticmethod
    def _summarize_discover_buckets(data: dict) -> str:
        """Builds a short human-readable summary of a discover/v1/ response.

        Useful to see at a glance which bucket types/display types came back
        and how many items each contained, without wading through the full
        raw response.

        Args:
            data (dict): Parsed JSON response of the discover/v1/ endpoint.

        Returns:
            str: Summary like "buckets=[ITEM/CLASSIC:12, HEADER/NOTHING_NEARBY:0]".

        """
        parts = []
        for bucket in data.get("buckets", []) or []:
            bucket_type = bucket.get("bucket_type", "?")
            display_type = bucket.get("display_type", "?")
            if bucket_type == "FILTER":
                filter_ids = [f.get("id") for f in bucket.get("filters", []) or [] if f.get("id")]
                parts.append(f"{bucket_type}/{display_type}:{{{','.join(filter_ids)}}}")
                continue
            item_count = len(bucket.get("items", []) or [])
            parts.append(f"{bucket_type}/{display_type}:{item_count}")
        return f"buckets=[{', '.join(parts)}]"

    @staticmethod
    def _extract_items_from_discover(data: dict, bucket_display_types: list[str] | None = None) -> list[dict]:
        """Flattens the bucketed discover/v1/ response into a plain item list.

        Args:
            data (dict): Parsed JSON response of the discover/v1/ endpoint.
            bucket_display_types (list[str] | None, optional): If set, only
                                                                items from
                                                                "ITEM" buckets
                                                                whose
                                                                display_type is
                                                                in this list
                                                                are included
                                                                (e.g.
                                                                ["FAVORITES"]).
                                                                None keeps
                                                                every "ITEM"
                                                                bucket.

        Returns:
            list[dict]: De-duplicated list of items found in "ITEM" buckets.

        """
        items = []
        seen_item_ids = set()
        for bucket in data.get("buckets", []) or []:
            if bucket.get("bucket_type") != "ITEM":
                continue
            if bucket_display_types and bucket.get("display_type") not in bucket_display_types:
                continue
            for item in bucket.get("items", []) or []:
                item_id = item.get("item", {}).get("item_id")
                if item_id is not None:
                    if item_id in seen_item_ids:
                        continue
                    seen_item_ids.add(item_id)
                items.append(item)
        return items

    def get_item(self, item_id: str, latitude: float | None = None, longitude: float | None = None) -> dict:
        """Retrieves detailed information for a specific item.

        Args:
            item_id (str): ID of the item to look up.
            latitude (float | None, optional): Latitude used as search
                                               origin. Defaults to None.
            longitude (float | None, optional): Longitude used as search
                                                origin. Defaults to None.

        Returns:
            dict: Item details.

        """
        self.login()
        if latitude is not None and longitude is not None:
            origin = {"latitude": latitude, "longitude": longitude}
        else:
            origin = None
        response = self._post(
            f"{API_ITEM_ENDPOINT}{item_id}",
            json={"origin": origin},
        )
        return response.json()

    def get_favorites(self) -> list[dict]:
        """Returns favorites of the current tgtg account.

        If `use_favorites_endpoint` is disabled (e.g. because item/v9/favorites
        is temporarily broken), this falls back to scanning for items around
        the configured `discover_latitude`/`discover_longitude` using the
        discover/v1/ endpoint instead. In that mode the returned items are not
        limited to the account's actual favorites - they are all items found
        within `discover_radius` kilometers of the configured location.

        Returns:
            List: List of items

        """
        if not self.use_favorites_endpoint:
            return self.get_items(
                favorites_only=False,
                latitude=self.discover_latitude or 0.0,
                longitude=self.discover_longitude or 0.0,
                radius=self.discover_radius,
                filters=self.discover_filters,
                bucket_display_types=self.discover_bucket_display_types,
            )
        items = []
        page = 0
        page_size = 100
        while True:
            new_items = self.get_items(favorites_only=True, page_size=page_size, page=page)
            items += new_items
            if len(new_items) < page_size:
                break
            page += 1
        return items

    def set_favorite(self, item_id: str, is_favorite: bool) -> None:
        self.login()
        self._post(
            FAVORITE_ITEM_ENDPOINT.format(item_id),
            json={"is_favorite": is_favorite},
        )

    def create_order(self, item_id: str, item_count: int) -> dict[str, str]:
        self.login()
        response = self._post(f"{CREATE_ORDER_ENDPOINT}/{item_id}", json={"item_count": item_count})
        if response.json().get("state") != "SUCCESS":
            raise TgtgAPIError(response.status_code, response.content)
        return response.json().get("order", {})

    def get_order_status(self, order_id: str) -> dict[str, str]:
        self.login()
        response = self._post(ORDER_STATUS_ENDPOINT.format(order_id))
        return response.json()

    def abort_order(self, order_id: str) -> None:
        """Use this when your order is not yet paid."""
        self.login()
        response = self._post(ABORT_ORDER_ENDPOINT.format(order_id), json={"cancel_reason_id": 1})
        if response.json().get("state") != "SUCCESS":
            raise TgtgAPIError(response.status_code, response.content)

    def get_manufactureritems(self) -> dict:
        self.login()
        response = self._post(
            MANUFACTURERITEM_ENDPOINT,
            json={
                "action_types_accepted": ["QUERY"],
                "display_types_accepted": ["LIST", "FILL"],
                "element_types_accepted": [
                    "ITEM",
                    "HIGHLIGHTED_ITEM",
                    "MANUFACTURER_STORY_CARD",
                    "DUO_ITEMS",
                    "DUO_ITEMS_V2",
                    "TEXT",
                    "PARCEL_TEXT",
                    "NPS",
                    "SMALL_CARDS_CAROUSEL",
                    "ITEM_CARDS_CAROUSEL",
                ],
            },
        )
        return response.json()


def prompt_via_browser(
    prompt="Enter value:",
    title="Input required",
    port=0,
    pin_callback: Callable[[], str] | None = None,
):
    done = threading.Event()
    result = {"value": None}
    server_holder = {"server": None}

    def set_result(value: str | None, source: str) -> None:
        if done.is_set() or not value:
            return
        value = value.strip()
        if not value:
            return
        result["value"] = value
        log.info("PIN received via %s", source)
        done.set()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args, **kwargs):
            # silence default logging
            pass

        def _send(self, code, body, content_type="text/html; charset=utf-8"):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.startswith("/submit"):
                qs = parse_qs(urlparse(self.path).query)
                set_result((qs.get("value", [""])[0]).strip(), "web form")
                self._send(200, "<h3>PIN received. You can close this tab.</h3>")
                return

            page = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body style="font-family: system-ui; padding: 2rem;">
  <h2>{html.escape(prompt)}</h2>
  <p>You can also reply with the PIN in Telegram if Telegram notifications are enabled.</p>
  <form action="/submit" method="get">
    <input name="value" autofocus inputmode="numeric" autocomplete="one-time-code" style="font-size: 1.1rem; padding: .4rem; width: 28rem; max-width: 90vw;" />
    <button type="submit" style="font-size: 1.1rem; padding: .4rem .8rem;">OK</button>
  </form>
</body>
</html>"""
            self._send(200, page)

    server = HTTPServer(("0.0.0.0", port), Handler)
    server.timeout = 0.5
    server_holder["server"] = server
    url = f"http://localhost:{server.server_port}/"

    def serve_until_done():
        while not done.is_set():
            server.handle_request()

    def request_pin_from_callback():
        if not pin_callback:
            return
        try:
            set_result(pin_callback(), "Telegram")
        except Exception as exc:
            log.warning("Telegram PIN request failed: %s", exc)

    web_thread = threading.Thread(target=serve_until_done, daemon=True)
    web_thread.start()
    telegram_thread = threading.Thread(target=request_pin_from_callback, daemon=True)
    telegram_thread.start()

    log.info("Enter PIN using the local web form: %s", url)
    if pin_callback:
        log.info("A Telegram PIN request was also sent to configured chat IDs.")

    done.wait()
    try:
        server.server_close()
    except Exception:
        pass
    if not result["value"]:
        raise TgtgLoginError("PIN input was cancelled or empty.")
    return result["value"]

