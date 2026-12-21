"""Optional real browser smoke check. Run from the project root with Playwright."""

import os
import secrets
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

import pyotp
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from usermgr.demo import ORIGIN, PORT, make_demo


def check(browser, code, screenshots):
    context = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 850})
    context.set_default_timeout(4500)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)

    def save(name):
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        if screenshots:
            page.screenshot(path=screenshots / (name + ".png"), full_page=True)

    def click(name):
        page.get_by_text(name, exact=True).first.click()

    def fill(field, value):
        page.locator(f'input[name="{field}"]').fill(value)

    def enroll(name, token, *, two_step=True):
        fill("username", name)
        fill("code", token)
        click("Continue")
        password = secrets.token_urlsafe(25)
        fill("password", password)
        fill("repeat", password)
        factor = None
        if two_step:
            factor = page.locator("#factor").text_content()
            fill("otp", pyotp.TOTP(factor).now())
        else:
            assert page.locator("#factor, input[name=otp]").count() == 0
        click("Activate and sign in")
        page.get_by_role("heading", name="My apps").wait_for()
        return password, factor

    def check_required():
        click("My account")
        page.get_by_role("heading", name="My account").wait_for()
        assert page.locator("input[name=otp][required]").count() == 1
        assert page.get_by_text("Turn off two-step verification", exact=True).count() == 0

    def open_app_tab(name):
        with context.expect_page() as opened:
            click(name)
        tab = opened.value
        tab.get_by_role("heading", name="Sample application").wait_for()
        assert tab.url == f"{ORIGIN}/{name.lower()}/"
        assert tab.evaluate("window.opener === null")
        assert page.url == ORIGIN + "/usermgr/"
        assert page.get_by_role("heading", name="My apps").is_visible()
        tab.get_by_text("Return to my apps", exact=True).click()
        tab.get_by_role("heading", name="My apps").wait_for()
        tab.close()
        assert context.pages == [page]

    def set_app_tabs(enabled):
        check_required()
        option = page.get_by_role("checkbox", name="Open registered apps in new browser tabs")
        assert option.is_checked() != enabled
        if not enabled:
            save("account" if page.viewport_size["width"] >= 720 else "account-admin-mobile")
        option.set_checked(enabled)
        page.get_by_role("button", name="Save preferences").click()
        page.get_by_text("Preferences saved", exact=True).wait_for()
        page.reload()
        assert option.is_checked() == enabled
        click("My apps")
        page.get_by_role("heading", name="My apps").wait_for()
        assert context.pages == [page]

    def check_tab_preference():
        set_app_tabs(False)
        click("Documents")
        page.get_by_role("heading", name="Sample application").wait_for()
        assert page.url == ORIGIN + "/documents/" and context.pages == [page]
        click("Return to my apps")
        set_app_tabs(True)

    def sign_in(name, password, factor=None):
        page.get_by_role("heading", name="Sign in", exact=True).wait_for()
        assert page.locator("input[name=otp]").count() == 0
        fill("username", name)
        fill("password", password)
        page.get_by_role("button", name="Sign in").click()
        if factor:
            page.get_by_role("heading", name="Two-step verification").wait_for()
            assert page.url == ORIGIN + "/usermgr/login/code"
            assert page.locator("input[name=username], input[name=password]").count() == 0
            assert page.locator("input[name=otp][required]").count() == 1
            save("login-code-mobile" if page.viewport_size["width"] < 720 else "login-code")
            fill("otp", pyotp.TOTP(factor).at(int(time.time()) + 30))
            page.get_by_role("button", name="Verify code").click()

    page.goto(ORIGIN + "/usermgr/")
    save("login")
    click("Have a setup code? Activate account")
    password, factor = enroll("demo", code)
    click("Sign out")
    sign_in("demo", password, factor)
    page.get_by_role("heading", name="My apps").wait_for()
    save("home")
    for name in ("Documents", "Reports"):
        open_app_tab(name)
    check_tab_preference()
    open_app_tab("Reports")
    check_required()
    click("App registry")
    click("Add an app manually")
    page.locator("details[open] input[name=name]").fill("Calendar")
    page.locator("details[open] input[name=app_id]").fill("calendar")
    page.locator("details[open] input[name=path]").fill("/calendar/")
    click("Add for approval")
    click("Approve")
    save("registry")
    click("Users")
    click("New user")
    fill("username", "sample.user")
    page.locator("input[value=documents]").check()
    page.locator("select[name=role_documents]").select_option("Admin")
    save("new-user")
    click("Create user")
    invitation = page.locator(".secret").text_content()
    click("Done")
    save("users")
    page.set_viewport_size({"width": 390, "height": 844})
    save("users-mobile")
    click("sample.user")
    save("edit-mobile")
    click("Activity")
    save("activity-mobile")
    click("Users")
    click("New user")
    fill("username", "reader")
    page.locator("input[value=reports]").check()
    click("Create user")
    reader_invite = page.locator(".secret").text_content()
    click("Sign out")
    save("login-mobile")
    click("Have a setup code? Activate account")
    password, factor = enroll("sample.user", invitation)
    assert page.locator(".tile").count() == 1
    assert page.get_by_text("Admin access").count() == 1
    assert page.get_by_text("App registry").count() == 0
    save("member-mobile")
    open_app_tab("Documents")
    check_tab_preference()
    check_required()
    click("Sign out everywhere")
    page.get_by_role("heading", name="Sign in").wait_for()
    page.goto(ORIGIN + "/usermgr/launch/documents")
    sign_in("sample.user", password, factor)
    page.get_by_role("heading", name="Sample application").wait_for()
    assert page.url == ORIGIN + "/documents/"
    page.goto(ORIGIN + "/usermgr/signout")
    page.get_by_role("heading", name="Sign out of UserMgr?").wait_for()
    page.locator("main").get_by_role("button", name="Sign out").click()
    page.get_by_role("heading", name="Sign in").wait_for()

    click("Have a setup code? Activate account")
    password, _ = enroll("reader", reader_invite, two_step=False)
    click("Sign out")
    sign_in("reader", password)
    page.get_by_text("User access", exact=True).wait_for()
    click("My account")
    assert page.locator("input[name=otp]").count() == 0
    save("account-mobile")
    click("Set up two-step verification")
    totp = pyotp.TOTP(page.locator("#factor").text_content())
    fill("current", password)
    fill("otp", totp.now())
    page.get_by_role("button", name="Turn on two-step verification").click()
    click("Turn off two-step verification")
    fill("current", password)
    fill("otp", totp.at(int(time.time()) + 30))
    page.get_by_role("button", name="Turn off two-step verification").click()
    page.get_by_text("Set up two-step verification", exact=True).wait_for()
    assert not errors, errors
    context.close()


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if out:
        out.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory() as root, sync_playwright() as playwright:
        app, code = make_demo(Path(root))
        with make_server("127.0.0.1", PORT, app, ssl_context="adhoc") as server:
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                with playwright.chromium.launch(
                    channel=os.environ.get("USERMGR_BROWSER_CHANNEL")
                ) as browser:
                    check(browser, code, out)
            finally:
                server.shutdown()
    print("Desktop and mobile browser workflows passed.")


if __name__ == "__main__":
    main()
