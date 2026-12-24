import secrets
import time
from typing import Any
import boto3

SESSION_EXPIRY_SECONDS: int = 30 * 60  # 30-minute idle expiry


class LiveSession:
    """Holds authenticated AWS session credentials strictly in server memory."""

    def __init__(
        self,
        session_id: str,
        account_id: str,
        account_id_masked: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        session_token: str | None = None,
    ) -> None:
        self.session_id = session_id
        self.account_id = account_id
        self.account_id_masked = account_id_masked
        self.region = region
        # Credentials stored strictly in memory
        self._access_key_id = access_key_id
        self._secret_access_key = secret_access_key
        self._session_token = session_token
        self.last_active = time.time()
        self.settings: dict[str, Any] = {
            "auto_scan_interval": "off",
            "slack_webhook": "",
            "telegram_webhook": "",
        }

    def touch(self) -> None:
        self.last_active = time.time()

    def is_expired(self) -> bool:
        return (time.time() - self.last_active) > SESSION_EXPIRY_SECONDS

    def get_boto3_session(self) -> boto3.Session:
        self.touch()
        kwargs: dict[str, Any] = {
            "aws_access_key_id": self._access_key_id,
            "aws_secret_access_key": self._secret_access_key,
            "region_name": self.region,
        }
        if self._session_token:
            kwargs["aws_session_token"] = self._session_token
        return boto3.Session(**kwargs)


_SESSIONS: dict[str, LiveSession] = {}


def create_session(
    account_id: str,
    account_id_masked: str,
    region: str,
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None = None,
) -> LiveSession:
    cleanup_expired_sessions()
    session_id = secrets.token_urlsafe(32)
    session = LiveSession(
        session_id=session_id,
        account_id=account_id,
        account_id_masked=account_id_masked,
        region=region,
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        session_token=session_token,
    )
    _SESSIONS[session_id] = session
    return session


def get_session(session_id: str | None) -> LiveSession | None:
    if not session_id or session_id not in _SESSIONS:
        return None
    session = _SESSIONS[session_id]
    if session.is_expired():
        _SESSIONS.pop(session_id, None)
        return None
    session.touch()
    return session


def delete_session(session_id: str | None) -> LiveSession | None:
    if session_id and session_id in _SESSIONS:
        return _SESSIONS.pop(session_id, None)
    return None


def cleanup_expired_sessions() -> None:
    now = time.time()
    expired = [sid for sid, s in _SESSIONS.items() if (now - s.last_active) > SESSION_EXPIRY_SECONDS]
    for sid in expired:
        _SESSIONS.pop(sid, None)
