"""Browser regression for real admin route and isolated report scenarios.
Run Vite at 127.0.0.1:18886 and Mekrov's web-panel-demo at 18881. Never
point this test at a production server; the API explicitly must be demo-only.
"""
import os,time
from playwright.sync_api import sync_playwright,expect
WEB='http://127.0.0.1:18886'
DEMO='http://127.0.0.1:18881'

def check_no_overflow(page):
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), page.evaluate('[document.documentElement.scrollWidth,innerWidth]')
    assert page.locator('.connection-path-grid').evaluate_all('(els)=>els.every(el=>el.scrollWidth<=el.clientWidth+1)')

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROME_BIN') or None,args=['--no-sandbox','--disable-dev-shm-usage'])
    page=browser.new_page(viewport={'width':375,'height':812},device_scale_factor=2,is_mobile=True,has_touch=True,reduced_motion='reduce')
    assert page.request.get(DEMO+'/api/info').json()['demo'] is True
    errors=[]; page.on('pageerror',lambda e: errors.append(str(e)))
    page.on('dialog',lambda dialog:dialog.accept())
    fixture={'enabled':False,'rows':[],'final':False}
    def proxy(route):
        request=route.request
        # Explicit test-only snapshots after exercising the genuine demo API.
        if fixture['enabled'] and request.url.endswith('/api/parity/job'):
            route.fulfill(json={'id':'ui-assertion-only','kind':'connection-test','status':'complete' if fixture['final'] else 'running','stage':'Final result' if fixture['final'] else 'Checking stability','report':{'stage':'Final result' if fixture['final'] else 'Checking stability','final':fixture['final'],'rows':fixture['rows']}},status=200);return
        headers={**request.headers,'origin':DEMO,'host':'127.0.0.1:18881'}
        route.fulfill(response=route.fetch(url=DEMO+request.url[len(WEB):],headers=headers))
    page.route(WEB+'/api/**',proxy)
    page.goto(WEB)
    page.get_by_role('button',name='فارسی',exact=True).click()
    page.locator('#demo-password').fill('mekrov-demo-2027');page.locator('button[type=submit]').click()
    page.locator('.bottom-nav .nav-link').filter(has_text='تست اتصال').click()
    cases=page.locator('.connection-case');expect(cases).to_have_count(28)
    all_ids=cases.locator('input').evaluate_all('(xs)=>xs.map(x=>x.value)')
    expect(page.locator('.connection-setup .connection-demo-flag')).to_be_visible()
    expect(page.locator('.connection-fortress-preview svg.connection-fortress')).to_have_attribute('data-lit','false')
    expect(page.locator('.connection-fortress-preview .fort-tower')).to_have_count(2)
    page.get_by_role('button',name='پاک کردن',exact=True).click()
    for id in ['mekrov-tcp','frp-quic','xdi-rvs','quic-datagram']:
        page.locator(f'.connection-case input[value="{id}"]').check()
    expect(page.locator('.connection-selected b')).to_have_text('4 / 28')
    expect(page.locator('.connection-setup')).to_be_visible();check_no_overflow_setup=page.evaluate('document.documentElement.scrollWidth<=innerWidth');assert check_no_overflow_setup
    page.screenshot(path='/tmp/connection-test-mobile-setup.png',full_page=True)
    page.get_by_role('button',name='شروع تست موقت',exact=True).click()
    expect(page.locator('.connection-pair textarea')).to_have_value('mekrov-demo://sample-only')
    expect(page.locator('.connection-path')).to_have_count(4)
    expect(page.locator('.connection-mini-card')).to_have_count(4)
    expect(page.locator('.connection-mini-card').first).to_be_visible()
    expect(page.locator('.connection-groups')).to_be_hidden()
    expect(page.locator('.connection-setup')).to_be_hidden()
    expect(page.get_by_role('button',name='لغو تست موقت',exact=True)).to_be_visible()
    e=page.locator('.connection-path[data-case-id="mekrov-tcp"]')
    expect(e.locator('.connection-echo-head strong')).not_to_have_text('60 / 60')
    assert e.locator('.connection-track').get_attribute('aria-valuemax')=='60'
    expect(page.locator('.connection-pair-details')).not_to_have_attribute('open','',timeout=4000)
    page.screenshot(path='/tmp/connection-test-mobile-live.png',full_page=True)
    page.locator('.connection-mini-card[data-mini-id=mekrov-tcp]').click()
    expect(e).to_be_visible()
    expect(e.locator('.connection-echo-head strong')).to_have_text('60 / 60',timeout=15000)
    expect(page.locator('.connection-result-group[data-tone=stable] .connection-path')).to_have_count(4)
    expect(page.locator('.connection-job-card .connection-demo-flag')).to_be_visible()
    assert e.locator('.connection-reading').nth(2).locator('b').inner_text()=='—'
    check_no_overflow(page)
    page.screenshot(path='/tmp/connection-test-mobile-demo-final.png',full_page=True)
    # Exercise role selection and cancellation against the real demo backend.
    page.locator('.connection-role-card').filter(has_text='خارج / کلاینت').click()
    expect(page.locator('.connection-client-form')).to_be_visible()
    page.locator('.connection-client-form textarea').fill('mekrov-demo://sample-only')
    page.get_by_role('button',name='شروع تست موقت',exact=True).click()
    expect(page.locator('.connection-job-state')).to_have_text('در حال اجرا')
    page.get_by_role('button',name='لغو تست موقت',exact=True).click()
    expect(page.locator('.connection-job-state')).to_have_text('لغو شده',timeout=10000)
    # Wire-shape fixture: these numbers are solely test assertions, not a network test.
    fixture['enabled']=True
    fixture['rows']=[{'id':id,'status':'testing','phase':'echo','total':60,'tried':20,'ok':17} for id in all_ids]
    expect(page.locator('.connection-mini-card')).to_have_count(28)
    expect(page.locator('.connection-mini-card').last.locator('strong')).to_have_text('17/60')
    expect(page.locator('.connection-mini-card svg.connection-fortress')).to_have_count(28)
    scene=page.locator('.connection-mini-card[data-mini-id=mekrov-tcp] svg.connection-fortress')
    expect(scene).to_have_attribute('data-verified','17')
    expect(scene).to_have_attribute('data-attempted','20')
    expect(scene).to_have_attribute('data-total','60')
    expect(scene).to_have_attribute('data-active','true')
    attempt_width,reply_width=scene.locator('clipPath rect').evaluate_all('(rs)=>rs.map(r=>Number(r.getAttribute("width")))')
    assert abs(attempt_width-52)<1e-6 and abs(reply_width-44.2)<1e-6
    assert scene.locator('.fort-lamps-off').get_attribute('d').count('M')==60
    assert scene.locator('.fort-probe-scout').evaluate('(el)=>getComputedStyle(el).animationName')=='none'
    page.emulate_media(reduced_motion='no-preference')
    page.evaluate("document.documentElement.dataset.motion='full'")
    assert scene.locator('.fort-probe-scout').evaluate('(el)=>getComputedStyle(el).animationName')=='fort-scout-travel'
    page.evaluate("document.documentElement.dataset.motion='reduced'")
    page.emulate_media(reduced_motion='reduce')
    expect(page.locator('.connection-rollup-item').nth(1).locator('strong')).to_have_text('476/1680')
    expect(page.locator('.connection-rollup-item').nth(1).locator('small')).to_contain_text('560/1680')
    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
    page.screenshot(path='/tmp/connection-test-mobile-all-28.png',full_page=True)
    scene.evaluate('(el)=>{el.setAttribute("data-regression-marker","same-node")}')
    fixture['rows'][0].update({'tried':21,'ok':18})
    expect(scene).to_have_attribute('data-verified','18')
    expect(scene).to_have_attribute('data-regression-marker','same-node')
    fixture['rows']=[
      {'id':'mekrov-tcp','status':'testing','phase':'connecting','connect_seconds':8,'total':60},
      {'id':'frp-quic','status':'testing','phase':'echo','total':60,'tried':20,'ok':17,'rtt_known':True,'rtt_ms':100.2,'jitter_ms':3,'loss_pct':15},
      {'id':'xdi-rvs','status':'waiting','phase':'queued','total':60},
      {'id':'quic-datagram','status':'testing','phase':'echo','tried':5,'ok':5,'total':60,'rtt_known':True},
    ]
    expect(page.locator('.connection-mini-card[data-mini-id=frp-quic] strong')).to_have_text('17/60')
    page.locator('.connection-mini-card[data-mini-id=frp-quic]').click()
    expect(page.locator('[data-case-id=frp-quic] .connection-echo-head strong')).to_have_text('17 / 60')
    expect(page.locator('[data-case-id=frp-quic] .connection-track')).to_have_attribute('aria-valuenow','20')
    expect(page.locator('[data-case-id=mekrov-tcp] .connection-phase')).to_contain_text('8s')
    expect(page.locator('[data-case-id=xdi-rvs] .connection-echo-head strong')).to_have_text('0 / 60')
    expect(page.locator('[data-case-id=quic-datagram] .connection-reading').nth(0).locator('b')).to_have_text('0ms')
    fixture['final']=True;fixture['rows']=[
      {'id':'mekrov-tcp','status':'ok','tried':60,'ok':60,'total':60,'rtt_known':True,'rtt_ms':92,'down_mbps':12.5,'up_mbps':20,'down_peak_mbps':23.9,'up_peak_mbps':28.4,'tested_port':'TCP control 28000; loopback TCP 28001','detail':'verified'},
      {'id':'frp-quic','status':'unstable','tried':60,'ok':17,'total':60,'rtt_known':True,'rtt_ms':130,'loss_pct':71.7,'detail':'Measurement interrupted'},
      {'id':'xdi-rvs','status':'skipped','detail':'Fixture: no measurement'},
      {'id':'quic-datagram','status':'down','tried':60,'total':60,'loss_pct':100},
    ]
    for name in ['stable','unstable','down','not']:expect(page.locator(f'.connection-result-group[data-tone={name}] .connection-path')).to_have_count(1)
    card=page.locator('[data-case-id=mekrov-tcp]')
    expect(card.locator('svg.connection-fortress')).to_have_attribute('data-lit','true')
    expect(card.locator('svg.connection-fortress')).to_have_attribute('data-verified','60')
    expect(page.locator('[data-case-id=quic-datagram] .fort-rockfall')).to_have_count(1)
    expect(page.locator('[data-case-id=frp-quic] .fort-unstable-mark')).to_have_count(1)
    expect(page.locator('[data-case-id=xdi-rvs] svg.connection-fortress')).to_have_attribute('data-lit','false')
    expect(card.locator('.connection-reading').nth(2).locator('b')).to_have_text('12.5Mb/s')
    expect(card.locator('.connection-reading').nth(2).locator('.connection-reading-foot')).to_contain_text('23.9')
    card.locator('summary').click();expect(card.locator('details')).to_have_attribute('open','')
    fixture['rows'][0]['detail']='verified, detail changed'
    expect(card.locator('details')).to_contain_text('verified, detail changed');expect(card.locator('details')).to_have_attribute('open','')
    check_no_overflow(page)
    page.screenshot(path='/tmp/connection-test-mobile-four-outcomes.png',full_page=True)
    page.locator('.topbar .language-button').click();expect(page.locator('.connection-job-card')).to_contain_text('Stable paths')
    # The same report must be responsive in English and the dawn theme.
    page.get_by_role('button',name='Dawn',exact=True).click()
    page.set_viewport_size({'width':1440,'height':900});check_no_overflow(page)
    expect(page.locator('.connection-result-group[data-tone=stable] .connection-path')).to_have_count(1)
    page.screenshot(path='/tmp/connection-test-desktop-dawn.png',full_page=True)
    assert not errors,errors
    print('PASS: real demo setup, catalog, role pairing, live 0..60, final, cancel; isolated UI report checks all outcomes, partial/zero readings, avg+peak speed, preserved evidence, both languages/themes and mobile/desktop without overflow.')
    browser.close()
