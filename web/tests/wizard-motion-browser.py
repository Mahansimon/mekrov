"""Check production wizard source through Vite + local compiled Go demo.
Never run against a production API. Start both in the same process namespace.
"""
import os
from playwright.sync_api import sync_playwright, expect
WEB='http://127.0.0.1:18885'; DEMO='http://127.0.0.1:18881'

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROME_BIN') or None,args=['--no-sandbox','--disable-dev-shm-usage'])
    for width,height,lang,reduce in [(1366,850,'en',False),(1366,850,'fa',False),(393,852,'en',False),(393,852,'fa',False),(375,700,'fa',True)]:
        page=browser.new_page(viewport={'width':width,'height':height},is_mobile=width<500,has_touch=width<500,reduced_motion='reduce' if reduce else 'no-preference')
        assert page.request.get(DEMO+'/api/info').json()['demo'] is True
        def proxy(route):
            request=route.request; reply=route.fetch(url=DEMO+request.url[len(WEB):],headers={**request.headers,'origin':DEMO,'host':'127.0.0.1:18881'});route.fulfill(response=reply)
        page.route(WEB+'/api/**',proxy)
        page.add_init_script(f'localStorage.setItem("mekrov.lang","{lang}");localStorage.setItem("mekrov.motion","{"reduced" if reduce else "full"}");')
        page_errors=[]; page.on('pageerror',lambda exc:page_errors.append(str(exc)))
        page.goto(WEB);page.locator('#demo-password').fill('mekrov-demo-2027');page.locator('button[type=submit]').click()
        fa=lang=='fa';create='ساخت تانل' if fa else 'Create tunnel'; nxt='ادامه' if fa else 'Continue';prev='بازگشت' if fa else 'Back'
        page.get_by_role('button',name=create,exact=True).first.click();root=page.locator('.live-wizard');scene=root.locator('.wizard-realm-svg');realm=root.locator('.wizard-realm');content=root.locator('.workflow-content');advance=root.get_by_role('button',name=nxt,exact=True)
        expect(root).to_be_visible();page.wait_for_timeout(500)
        scene.evaluate('(node)=>node.dataset.persistent="same"'); bounds=[realm.bounding_box(),content.bounding_box()]
        def stable(stage):
            expect(root).to_have_attribute('data-stage',str(stage));expect(scene).to_have_attribute('data-persistent','same')
            for handle,initial in zip((realm,content),bounds):
                now=handle.bounding_box();assert all(abs(now[k]-initial[k])<=1 for k in ('x','y','width','height')),(width,height,lang,stage,initial,now)
            assert root.evaluate('el=>el.scrollWidth===el.clientWidth'), 'horizontal overflow'
        root.locator('#wizard-name').fill('Repoz');root.locator('#wizard-host').fill('198.51.100.24');expect(realm).to_have_attribute('data-ready','true');stable(1)
        path=root.locator('.wr-flow-line');page.wait_for_timeout(800);d1=path.evaluate('el=>getComputedStyle(el).strokeDasharray')
        screenshots=os.environ.get('WIZARD_SCREENSHOTS');
        if screenshots:page.screenshot(path=f'{screenshots}-{width}-{lang}-1.png')
        advance.click();stable(2);root.locator('#wizard-publishedPort').fill('30444');root.locator('#wizard-targetPort').fill('30445');expect(root.locator('.wr-port-labels')).to_contain_text('30444');page.wait_for_timeout(850);d2=path.evaluate('el=>getComputedStyle(el).strokeDasharray');assert d1!=d2,(d1,d2)
        if not reduce:assert root.locator('.wizard-stage').evaluate('el=>getComputedStyle(el).animationName')!='none'
        advance.click();stable(3);expect(realm).to_have_attribute('data-flow','true');root.locator('[name=maxStreams]').fill('512');root.locator('#wizard-controlPort').fill('19010');expect(root.locator('.wr-route-label')).to_contain_text('19010')
        if screenshots:page.screenshot(path=f'{screenshots}-{width}-{lang}-3.png')
        advance.click();stable(4);expect(root.locator('pre')).to_contain_text('"maxStreams": 512');expect(root.locator('pre')).to_contain_text('"name": "Repoz"')
        if screenshots:page.screenshot(path=f'{screenshots}-{width}-{lang}-4.png')
        root.get_by_role('button',name=prev,exact=True).click();stable(3);expect(root.locator('[name=maxStreams]')).to_have_value('512');advance.click();stable(4)
        root.locator('.workflow-steps button').nth(0).click();stable(1);expect(root.locator('#wizard-name')).to_have_value('Repoz');advance.click();stable(2);expect(root.locator('#wizard-publishedPort')).to_have_value('30444');advance.click();stable(3);expect(root.locator('[name=maxStreams]')).to_have_value('512');advance.click();stable(4)
        for _ in range(18):
            page.keyboard.press('Tab');assert root.evaluate('el=>el.contains(document.activeElement)'), 'focus escaped wizard'
        if reduce:assert scene.evaluate('el=>el.animationsPaused()') and root.locator('.wizard-stage').evaluate('el=>getComputedStyle(el).animationName')=='none'
        assert not page_errors,page_errors
        print(f'PASS {width}x{height} {lang} reduced={reduce}: persistent scene, stable geometry all 4 stages, actual ports, advanced values, keyboard trap, no horizontal overflow')
        page.close()
    browser.close()
