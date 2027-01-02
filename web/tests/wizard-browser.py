"""Integration regression: actual UI served by Vite, API from isolated Go demo.
Usage: run Vite on port 18885 and the compiled Mekrov web-panel-demo on 18881
in the same local environment; then set CHROME_BIN if needed and run this file.
Never point it at a live server: demo-only API is required and verified.
"""
import os
from playwright.sync_api import sync_playwright, expect
WEB = 'http://127.0.0.1:18885'
DEMO = 'http://127.0.0.1:18881'

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get('CHROME_BIN') or None, args=['--no-sandbox','--disable-dev-shm-usage'])
    page = browser.new_page(viewport={'width':393,'height':852},device_scale_factor=2,is_mobile=True,has_touch=True,reduced_motion='reduce')
    info=page.request.get(DEMO+'/api/info')
    assert info.ok and info.json()['demo'] is True, 'refusing non-demo backend'
    def proxy(route):
        request=route.request
        headers={**request.headers,'origin':DEMO,'host':'127.0.0.1:18881'}
        reply=route.fetch(url=DEMO+request.url[len(WEB):],headers=headers)
        route.fulfill(response=reply)
    page.route(WEB+'/api/**',proxy)
    page.goto(WEB)
    page.get_by_role('button',name='فارسی',exact=True).click()
    page.locator('#demo-password').fill('mekrov-demo-2027')
    page.locator('button[type=submit]').click()
    page.get_by_role('button',name='ساخت تانل',exact=True).first.click()
    wizard=page.locator('.workflow-screen')
    name=wizard.locator('#wizard-name')
    host=wizard.locator('#wizard-host')
    alert=wizard.locator('#wizard-validation-error')
    advance=wizard.get_by_role('button',name='ادامه',exact=True)
    expect(name).to_be_visible()
    for invalid in ['../Repoz','_wrong','N'*49]:
        name.fill(invalid)
        advance.click()
        expect(name).to_have_attribute('aria-invalid','true')
        expect(alert).to_contain_text('۴۸')
    name.fill('Repoz')
    host.fill('http://bad.example')
    advance.click()
    expect(host).to_have_attribute('aria-invalid','true')
    expect(alert).to_contain_text('نشانی معتبر')
    host.fill('198.51.100.24')
    advance.click()
    expect(wizard.locator('h2').first).to_have_text('پورت‌ها')
    if os.environ.get('WIZARD_PROOF'):
        page.screenshot(path=os.environ['WIZARD_PROOF'])
    advance.click()
    expect(wizard.locator('h2').first).to_have_text('اتصال')
    advance.click()
    expect(wizard.locator('h2').first).to_have_text('بازبینی')
    expect(wizard.locator('pre')).to_contain_text('"name": "Repoz"')
    wizard.get_by_role('button',name='ساخت تانل',exact=True).click()
    expect(wizard).to_contain_text('کانفیگ ساخته شد')
    wizard.get_by_role('button',name='بستن',exact=True).last.click()
    page.get_by_role('button',name='ساخت تانل',exact=True).first.click()
    name=page.locator('#wizard-name')
    name.fill('Repoz')
    page.locator('.workflow-screen').get_by_role('button',name='ادامه',exact=True).click()
    expect(page.locator('#wizard-validation-error')).to_contain_text('قبلاً')
    print('PASS: actual React wizard in Persian mobile with real demo HTTP API; Repoz exact casing, distinct host error, safe invalid names, full create and duplicate rejection.')
    browser.close()
