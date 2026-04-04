#!/usr/bin/env python3
"""
使用 Camoufox 绕过 Cloudflare 验证执行 Linux.do 签到
"""

import json
import os
import time
from urllib.parse import urlparse, parse_qs
from camoufox.async_api import AsyncCamoufox
from playwright_captcha import CaptchaType, ClickSolver, FrameworkType
from utils.browser_utils import filter_cookies, take_screenshot, save_page_content_to_file
from utils.config import ProviderConfig
from utils.get_headers import get_browser_headers, print_browser_headers
from utils.storage_state import ensure_storage_state_from_env

STORAGE_STATE_ENV_NAME = "STORATE_STATES_LINUXDO"
APPROVE_BUTTON_SELECTOR = 'a[href^="/oauth2/approve"]'
LINUXDO_CHALLENGE_SETTLE_MS = 20000


def is_logged_in_linuxdo_url(current_url: str, provider_origin: str, has_allow_button: bool = False) -> bool:
    """判断当前 URL 是否表示 Linux.do 缓存登录态仍然有效。"""
    if not current_url:
        return False

    if current_url.startswith(provider_origin):
        return True

    if has_allow_button:
        return True

    if current_url.startswith("https://linux.do/session/sso_provider"):
        return True

    if current_url.startswith("https://linux.do/") and "/login" not in current_url and "/challenge" not in current_url:
        return True

    return False


def is_linuxdo_oauth_callback_url(current_url: str, provider_origin: str) -> bool:
    """判断当前 URL 是否已经回调到 provider。"""
    if not current_url:
        return False

    if current_url.startswith(provider_origin):
        return True

    return "code=" in current_url


def is_linuxdo_sso_provider_url(current_url: str) -> bool:
    """判断当前 URL 是否停留在 Linux.do 的 SSO 中转页。"""
    return bool(current_url) and current_url.startswith("https://linux.do/session/sso_provider")


def detect_linuxdo_challenge_type(
    current_url: str,
    page_title: str,
    page_content: str,
) -> CaptchaType | None:
    """识别 Linux.do 当前页面是否为 Cloudflare 挑战页。"""
    page_text = "\n".join(
        [
            (current_url or "").lower(),
            (page_title or "").lower(),
            (page_content or "").lower(),
        ]
    )

    challenge_markers = (
        "just a moment",
        "checking your browser",
        "please wait while we verify",
        "请稍候",
        "challenge-platform",
        "__cf_chl",
        "challenges.cloudflare.com",
        "验证成功。正在等待 linux.do 响应",
    )
    if not any(marker in page_text for marker in challenge_markers):
        # GitHub Runner 上偶发拿不到挑战页文案，但会一直卡在 sso_provider 中转页。
        # 这种情况下主动按 Turnstile 分支尝试一次，避免死等回调。
        if is_linuxdo_sso_provider_url(current_url):
            return CaptchaType.CLOUDFLARE_TURNSTILE
        return None

    turnstile_markers = (
        "turnstile",
        "cf-turnstile",
        "验证成功。正在等待 linux.do 响应",
    )
    if any(marker in page_text for marker in turnstile_markers):
        return CaptchaType.CLOUDFLARE_TURNSTILE

    return CaptchaType.CLOUDFLARE_INTERSTITIAL


async def solve_linuxdo_challenge_if_present(page, solver, account_name: str) -> bool:
    """如果当前页面是 Linux.do 挑战页，则尝试自动处理。"""
    page_title = await page.title()
    page_content = await page.content()
    challenge_type = detect_linuxdo_challenge_type(page.url, page_title, page_content)
    if challenge_type is None:
        return False

    print(f"ℹ️ {account_name}: Cloudflare challenge detected on Linux.do, type={challenge_type.value}")
    candidate_types = [challenge_type]
    if challenge_type == CaptchaType.CLOUDFLARE_TURNSTILE:
        candidate_types.append(CaptchaType.CLOUDFLARE_INTERSTITIAL)

    for candidate_type in candidate_types:
        try:
            await solver.solve_captcha(captcha_container=page, captcha_type=candidate_type)
            print(f"✅ {account_name}: Cloudflare challenge auto-solved with {candidate_type.value}")
            await page.wait_for_timeout(5000)
            return True
        except Exception as solve_err:
            print(f"⚠️ {account_name}: Auto-solve failed with {candidate_type.value}: {solve_err}")

    # 即使自动求解失败，也标记为挑战页，交给后续轮询继续等待页面变化。
    await page.wait_for_timeout(3000)
    return True


async def complete_linuxdo_oauth_authorization(
    page,
    solver,
    account_name: str,
    provider_origin: str,
    redirect_pattern: str,
    timeout_ms: int = 90000,
) -> tuple[bool, bool]:
    """完成 Linux.do OAuth 授权，兼容按钮页、挑战页和直接回调。"""
    deadline = time.monotonic() + timeout_ms / 1000
    challenge_detected = False
    approve_clicked = False
    redirect_wait_logged = False
    last_challenge_solved_at = 0.0
    last_challenge_page_url = ""
    challenge_settle_logged = False
    challenge_same_page_logged = False

    while time.monotonic() < deadline:
        current_url = page.url
        if is_linuxdo_oauth_callback_url(current_url, provider_origin):
            if current_url.startswith(f"{provider_origin}/console/token"):
                print(
                    f"ℹ️ {account_name}: Already redirected to /console/token, skipping redirect_pattern wait"
                )
            else:
                print(f"ℹ️ {account_name}: OAuth callback reached: {current_url}")
            return True, challenge_detected

        allow_btn_ele = await page.query_selector(APPROVE_BUTTON_SELECTOR)
        if allow_btn_ele:
            if not approve_clicked:
                print(f"ℹ️ {account_name}: Waiting for authorization button...")
                print(f"✅ {account_name}: Approve button found, proceeding to authorization")
                await allow_btn_ele.click()
                approve_clicked = True
                await page.wait_for_timeout(3000)
            else:
                await page.wait_for_timeout(1500)
            continue

        if not redirect_wait_logged:
            print(f"ℹ️ {account_name}: Waiting for OAuth callback to: {redirect_pattern}")
            redirect_wait_logged = True

        if challenge_detected and last_challenge_solved_at and is_linuxdo_sso_provider_url(current_url):
            if current_url == last_challenge_page_url:
                elapsed_ms = (time.monotonic() - last_challenge_solved_at) * 1000
                if elapsed_ms < LINUXDO_CHALLENGE_SETTLE_MS:
                    if not challenge_settle_logged:
                        print(f"ℹ️ {account_name}: Challenge solved, waiting for Linux.do SSO handoff...")
                        challenge_settle_logged = True
                    await page.wait_for_timeout(3000)
                    continue
                if not challenge_same_page_logged:
                    print(
                        f"ℹ️ {account_name}: Still on the same Linux.do SSO page after challenge solve, waiting for callback..."
                    )
                    challenge_same_page_logged = True
                await page.wait_for_timeout(3000)
                continue
            challenge_settle_logged = False
            challenge_same_page_logged = False

        if await solve_linuxdo_challenge_if_present(page, solver, account_name):
            challenge_detected = True
            last_challenge_solved_at = time.monotonic()
            last_challenge_page_url = current_url
            challenge_settle_logged = False
            challenge_same_page_logged = False
            continue

        await page.wait_for_timeout(1500)

    return False, challenge_detected


class LinuxDoSignIn:
    """使用 Linux.do 登录授权类"""

    def __init__(
        self,
        account_name: str,
        provider_config: ProviderConfig,
        username: str,
        password: str,
    ):
        """初始化

        Args:
            account_name: 账号名称
            provider_config: 提供商配置
            username: Linux.do 用户名
            password: Linux.do 密码
        """
        self.account_name = account_name
        self.provider_config = provider_config
        self.username = username
        self.password = password

    async def signin(
        self,
        client_id: str,
        auth_state: str,
        auth_cookies: list,
        cache_file_path: str = "",
    ) -> tuple[bool, dict, dict | None]:
        """使用 Linux.do 账号执行登录授权

        Args:
            client_id: OAuth 客户端 ID
            auth_state: OAuth 认证状态
            auth_cookies: OAuth 认证 cookies
            cache_file_path: 缓存文件

        Returns:
            (成功标志, 用户信息字典, 浏览器指纹头部信息或None)
            - 浏览器指纹头部信息仅在检测到 Cloudflare 验证页面时返回
        """
        print(f"ℹ️ {self.account_name}: Executing sign-in with Linux.do")
        print(
            f"ℹ️ {self.account_name}: Using client_id: {client_id}, auth_state: {auth_state}, cache_file: {cache_file_path}"
        )

        # 使用 Camoufox 启动浏览器
        async with AsyncCamoufox(
            # persistent_context=True,
            # user_data_dir=tmp_dir,
            headless=False,
            humanize=True,
            locale="en-US",
            os="macos",  # 强制使用 macOS 指纹，避免跨平台指纹不一致问题
            config={
                "forceScopeAccess": True,
            },
        ) as browser:
            ensure_storage_state_from_env(
                    cache_file_path,
                    self.account_name,
                    self.username,
                    env_name=STORAGE_STATE_ENV_NAME,
            )
            
            # 只有在缓存文件存在时才加载 storage_state
            storage_state = cache_file_path if os.path.exists(cache_file_path) else None
            if storage_state:
                print(f"ℹ️ {self.account_name}: Found cache file, restore storage state")
            else:
                print(f"ℹ️ {self.account_name}: No cache file found, starting fresh")

            context = await browser.new_context(storage_state=storage_state)

            # 设置从参数获取的 auth cookies 到页面上下文
            if auth_cookies:
                await context.add_cookies(auth_cookies)
                print(f"ℹ️ {self.account_name}: Set {len(auth_cookies)} auth cookies from provider")
            else:
                print(f"ℹ️ {self.account_name}: No auth cookies to set")

            page = await context.new_page()

            async with ClickSolver(
                framework=FrameworkType.CAMOUFOX, page=page, max_attempts=5, attempt_delay=3
            ) as solver:

                try:
                    # 检查是否已经登录（通过缓存恢复）
                    is_logged_in = False
                    cloudflare_challenge_detected = False
                    oauth_url = (
                        f"https://connect.linux.do/oauth2/authorize?"
                        f"response_type=code&client_id={client_id}&state={auth_state}"
                    )

                    if os.path.exists(cache_file_path):
                        try:
                            print(f"ℹ️ {self.account_name}: Checking login status at {oauth_url}")
                            # 直接访问授权页面检查是否已登录
                            response = await page.goto(oauth_url, wait_until="domcontentloaded")
                            current_url = response.url if response else page.url
                            print(f"ℹ️ {self.account_name}: redirected to app page {current_url}")
                            await save_page_content_to_file(page, "sign_in_check", self.account_name, prefix="linuxdo")

                            # 登录后可能直接跳转回应用页面，也可能停留在 Linux.do 的 SSO 中转页
                            allow_btn = await page.query_selector(APPROVE_BUTTON_SELECTOR)
                            if is_logged_in_linuxdo_url(
                                current_url,
                                self.provider_config.origin,
                                has_allow_button=allow_btn is not None,
                            ):
                                is_logged_in = True
                                print(
                                    f"✅ {self.account_name}: Already logged in via cache, proceeding to authorization"
                                )
                            else:
                                print(f"ℹ️ {self.account_name}: Cache session expired, need to login again")
                        except Exception as e:
                            print(
                                f"⚠️ {self.account_name}: Failed to check login status: {e}\n"
                                f"Current page is: {page.url}"
                            )

                    # 如果未登录，则执行登录流程
                    if not is_logged_in:
                        try:
                            print(f"ℹ️ {self.account_name}: Starting to sign in linux.do")

                            await page.goto("https://linux.do/login", wait_until="domcontentloaded")

                            cloudflare_challenge_detected |= await solve_linuxdo_challenge_if_present(
                                page,
                                solver,
                                self.account_name,
                            )

                            await page.fill("#login-account-name", self.username)
                            await page.wait_for_timeout(2000)
                            await page.fill("#login-account-password", self.password)
                            await page.wait_for_timeout(2000)
                            await page.click("#login-button")
                            await page.wait_for_timeout(10000)

                            await save_page_content_to_file(page, "sign_in_result", self.account_name, prefix="linuxdo")

                            try:
                                current_url = page.url
                                print(f"ℹ️ {self.account_name}: Current page url is {current_url}")
                                cloudflare_challenge_detected |= await solve_linuxdo_challenge_if_present(
                                    page,
                                    solver,
                                    self.account_name,
                                )

                            except Exception as e:
                                print(f"⚠️ {self.account_name}: Possible Cloudflare challenge: {e}")
                                # 即使超时，也尝试继续
                                pass

                            # 保存新的会话状态
                            await context.storage_state(path=cache_file_path)
                            print(f"✅ {self.account_name}: Storage state saved to cache file")

                        except Exception as e:
                            print(f"❌ {self.account_name}: Error occurred while signing in linux.do: {e}")
                            await take_screenshot(page, "signin_bypass_error", self.account_name)
                            return False, {"error": "Linux.do sign-in error"}, None

                        # 登录后访问授权页面
                        try:
                            print(f"ℹ️ {self.account_name}: Navigating to authorization page: {oauth_url}")
                            await page.goto(oauth_url, wait_until="domcontentloaded")
                        except Exception as e:
                            print(f"❌ {self.account_name}: Failed to navigate to authorization page: {e}")
                            await take_screenshot(page, "auth_page_navigation_failed_bypass", self.account_name)
                            return False, {"error": "Linux.do authorization page navigation failed"}, None

                    redirect_pattern = self.provider_config.get_linuxdo_auth_redirect_pattern()
                    authorization_success, challenge_seen = await complete_linuxdo_oauth_authorization(
                        page,
                        solver,
                        self.account_name,
                        self.provider_config.origin,
                        redirect_pattern,
                    )
                    cloudflare_challenge_detected |= challenge_seen

                    if not authorization_success:
                        print(
                            f"❌ {self.account_name}: Linux.do OAuth callback timeout\n"
                            f"Current page is: {page.url}"
                        )
                        await take_screenshot(page, "linuxdo_authorization_failed", self.account_name)
                        return False, {"error": "Linux.do authorization failed"}, None

                    # 从 localStorage 获取 user 对象并提取 id
                    api_user = None
                    try:
                        try:
                            await page.wait_for_function('localStorage.getItem("user") !== null', timeout=10000)
                        except Exception:
                            await page.wait_for_timeout(5000)

                        user_data = await page.evaluate("() => localStorage.getItem('user')")
                        if user_data:
                            user_obj = json.loads(user_data)
                            api_user = user_obj.get("id")
                            if api_user:
                                print(f"✅ {self.account_name}: Got api user: {api_user}")
                            else:
                                print(f"⚠️ {self.account_name}: User id not found in localStorage")
                        else:
                            print(f"⚠️ {self.account_name}: User data not found in localStorage")
                    except Exception as e:
                        print(f"⚠️ {self.account_name}: Error reading user from localStorage: {e}")

                    if api_user:
                        print(f"✅ {self.account_name}: OAuth authorization successful")

                        # 提取 session cookie，只保留与 provider domain 匹配的
                        restore_cookies = await page.context.cookies()
                        user_cookies = filter_cookies(restore_cookies, self.provider_config.origin)

                        result = {"cookies": user_cookies, "api_user": api_user}

                        # 只有当检测到 Cloudflare 验证页面时，才获取并返回浏览器指纹头部信息
                        browser_headers = None
                        if cloudflare_challenge_detected:
                            browser_headers = await get_browser_headers(page)
                            print_browser_headers(self.account_name, browser_headers)
                            print(
                                f"ℹ️ {self.account_name}: Browser headers returned (Cloudflare challenge was detected)"
                            )
                        else:
                            print(
                                f"ℹ️ {self.account_name}: Browser headers not returned (no Cloudflare challenge detected)"
                            )

                        return True, result, browser_headers
                    else:
                        print(f"⚠️ {self.account_name}: OAuth callback received but no user ID found")
                        await take_screenshot(page, "oauth_failed_no_user_id_bypass", self.account_name)
                        parsed_url = urlparse(page.url)
                        query_params = parse_qs(parsed_url.query)

                        # 如果 query 中包含 code，说明 OAuth 回调成功
                        if "code" in query_params:
                            print(f"✅ {self.account_name}: OAuth code received: {query_params.get('code')}")
                            # 只有当检测到 Cloudflare 验证页面时，才获取并返回浏览器指纹头部信息
                            browser_headers = None
                            if cloudflare_challenge_detected:
                                browser_headers = await get_browser_headers(page)
                                print_browser_headers(self.account_name, browser_headers)
                                print(
                                    f"ℹ️ {self.account_name}: Browser headers returned (Cloudflare challenge was detected)"
                                )
                            else:
                                print(
                                    f"ℹ️ {self.account_name}: Browser headers not returned (no Cloudflare challenge detected)"
                                )
                            return True, query_params, browser_headers
                        else:
                            print(f"❌ {self.account_name}: OAuth failed, no code in callback")
                            return (
                                False,
                                {
                                    "error": "Linux.do OAuth failed - no code in callback",
                                },
                                None,
                            )

                except Exception as e:
                    print(f"❌ {self.account_name}: Error occurred while processing linux.do page: {e}")
                    await take_screenshot(page, "page_navigation_error_bypass", self.account_name)
                    return False, {"error": "Linux.do page navigation error"}, None
                finally:
                    await page.close()
                    await context.close()
