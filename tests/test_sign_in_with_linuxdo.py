import sys
from pathlib import Path


project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from sign_in_with_linuxdo import is_logged_in_linuxdo_url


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
