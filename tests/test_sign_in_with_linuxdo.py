import asyncio
import sys
from pathlib import Path


project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

import sign_in_with_linuxdo as linuxdo_module
from playwright_captcha import CaptchaType

from sign_in_with_linuxdo import (
    complete_linuxdo_oauth_authorization,
    detect_linuxdo_challenge_type,
    is_linuxdo_oauth_callback_url,
    is_linuxdo_sso_provider_url,
    is_logged_in_linuxdo_url,
)


def test_is_logged_in_linuxdo_url_accepts_provider_redirect():
    assert is_logged_in_linuxdo_url(
        "https://anyrouter.top/oauth/callback?code=123",
        "https://anyrouter.top",
    )


def test_is_logged_in_linuxdo_url_accepts_sso_handoff_page():
    assert is_logged_in_linuxdo_url(
        "https://linux.do/session/sso_provider?sig=abc&sso=xyz",
        "https://anyrouter.top",
    )


def test_is_logged_in_linuxdo_url_rejects_login_page_without_allow_button():
    assert not is_logged_in_linuxdo_url(
        "https://linux.do/login",
        "https://anyrouter.top",
    )


def test_is_linuxdo_oauth_callback_url_accepts_provider_redirect():
    assert is_linuxdo_oauth_callback_url(
        "https://anyrouter.top/oauth/callback?code=123",
        "https://anyrouter.top",
    )


def test_detect_linuxdo_challenge_type_identifies_turnstile_page():
    page_content = """
    <html>
      <head>
        <title>请稍候…</title>
        <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
      </head>
      <body>验证成功。正在等待 linux.do 响应</body>
    </html>
    """
    assert (
        detect_linuxdo_challenge_type(
            "https://linux.do/session/sso_provider?sig=abc",
            "请稍候…",
            page_content,
        )
        == CaptchaType.CLOUDFLARE_TURNSTILE
    )


def test_detect_linuxdo_challenge_type_identifies_interstitial_page():
    page_content = """
    <html>
      <head>
        <title>Just a moment...</title>
        <script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>
      </head>
      <body>Checking your browser before accessing linux.do.</body>
    </html>
    """
    assert (
        detect_linuxdo_challenge_type(
            "https://linux.do/session/sso_provider?sig=abc&__cf_chl_rt_tk=1",
            "Just a moment...",
            page_content,
        )
        == CaptchaType.CLOUDFLARE_INTERSTITIAL
    )


def test_is_linuxdo_sso_provider_url_accepts_handoff_page():
    assert is_linuxdo_sso_provider_url(
        "https://linux.do/session/sso_provider?sig=abc&sso=xyz",
    )


def test_detect_linuxdo_challenge_type_falls_back_for_sso_provider_page():
    assert (
        detect_linuxdo_challenge_type(
            "https://linux.do/session/sso_provider?sig=abc&sso=xyz",
            "",
            "<html><body></body></html>",
        )
        == CaptchaType.CLOUDFLARE_TURNSTILE
    )


def test_complete_linuxdo_oauth_authorization_waits_for_sso_handoff(monkeypatch):
    class FakePage:
        def __init__(self):
            self.url = "https://linux.do/session/sso_provider?sig=abc&sso=xyz"
            self.wait_calls = []

        async def query_selector(self, selector):
            return None

        async def wait_for_timeout(self, timeout_ms):
            self.wait_calls.append(timeout_ms)
            self.url = "https://anyrouter.top/oauth/callback?code=123"

    page = FakePage()
    solve_calls = []
    monotonic_values = iter([0.0, 1.0, 2.0, 3.0, 25.0, 26.0])

    class FakeTime:
        @staticmethod
        def monotonic():
            return next(monotonic_values)

    async def fake_solve(page, solver, account_name):
        solve_calls.append((page.url, account_name))
        return len(solve_calls) == 1

    monkeypatch.setattr(linuxdo_module, "time", FakeTime())
    monkeypatch.setattr(linuxdo_module, "solve_linuxdo_challenge_if_present", fake_solve)

    success, challenge_seen = asyncio.run(
        complete_linuxdo_oauth_authorization(
            page,
            solver=object(),
            account_name="test@example.com",
            provider_origin="https://anyrouter.top",
            redirect_pattern="https://anyrouter.top/oauth/**",
        )
    )

    assert success is True
    assert challenge_seen is True
    assert solve_calls == [
        ("https://linux.do/session/sso_provider?sig=abc&sso=xyz", "test@example.com"),
    ]
    assert page.wait_calls == [3000]
