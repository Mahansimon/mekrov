from playwright.sync_api import sync_playwright,expect
import os,time
URL='http://127.0.0.1:18881'; CHROME=os.environ.get('CHROME_BIN')
assert os.environ.get('MEKROV_DEMO_ONLY')=='1'
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=CHROME,args=['--no-sandbox','--disable-dev-shm-usage'])
 for W,H,lang,theme in [(393,852,'fa','night'),(375,700,'fa','dawn'),(1280,800,'en','night'),(1280,800,'en','dawn')]:
  ctx=b.new_context(viewport={'width':W,'height':H},device_scale_factor=1,is_mobile=W<500,has_touch=W<500,reduced_motion='no-preference');ctx.add_init_script(f"localStorage.setItem('mekrov.lang','{lang}');localStorage.setItem('mekrov.theme','{theme}'); localStorage.setItem('mekrov.motion','full');")
  p=ctx.new_page();err=[];p.on('pageerror',lambda e:err.append(str(e)));p.on('dialog',lambda d:d.accept());assert p.request.get(URL+'/api/info').json()['demo'] is True;p.goto(URL);p.locator('#demo-password').wait_for();p.locator('#demo-password').fill('mekrov-demo-2027');p.locator('button[type=submit]').click();expect(p.locator('.app-shell')).to_be_visible(timeout=10000);p.wait_for_timeout(500)
  navs={'overview':('Overview','نقشه'),'tunnels':('Tunnels','تانل‌ها'),'test':('Connection Test','تست اتصال'),'settings':('Settings','تنظیمات'),'host':('Server','سرور'),'networks':('TUN Networks','شبکه‌ها'),'logs':('Logs & analytics','لاگ و آمار'),'port':('Check Port','بررسی پورت'),'backup':('Backup & restore','پشتیبان‌گیری و بازیابی'),'updates':('Updates','به‌روزرسانی')};L=lambda a,b:b if lang=='fa' else a
  def go(r):
   name=navs[r][lang=='fa'];
   if W<500:
    if r in ['overview','tunnels','test','settings']:p.locator('.bottom-nav').get_by_role('button',name=name,exact=True).click()
    else:
     p.locator('.bottom-nav').get_by_role('button',name=L('Tools','ابزارها'),exact=True).click();p.locator('dialog').get_by_role('button',name=name,exact=True).click()
   else:p.locator('.sidebar').get_by_role('button',name=name,exact=True).click()
   expect(p.locator('.page-body')).to_have_attribute('data-route',r);p.wait_for_timeout(350)
  widths=[]
  for route in navs:
   go(route);assert p.evaluate('document.documentElement.scrollWidth<=innerWidth+1'),(W,lang,route);widths.append(round(p.locator('.content').bounding_box()['width'],1));assert p.locator('.page-body').inner_text().strip(),(route,lang);assert not err,err
   if W==393:p.screenshot(path=f'/tmp/mekrov028-integrated-{route}.png')
   if route=='port':
    p.locator('.tool-card input[type=number]').fill('2053');p.locator('.tool-card').get_by_role('button',name=L('Check Port','بررسی پورت'),exact=True).click();expect(p.locator('.operational-transcript')).to_contain_text('TCP');assert p.locator('.operational-transcript code').count()>0
   if route=='logs':
    p.locator('.tool-card select').select_option(index=1);p.get_by_role('button',name=L('Recent logs','لاگ اخیر'),exact=True).click();expect(p.locator('.operational-transcript')).to_be_visible();p.get_by_role('button',name=L('Follow live','دنبال کردن زنده'),exact=True).click();expect(p.get_by_role('button',name=L('Pause','مکث'),exact=True)).to_be_visible();p.get_by_role('button',name=L('Pause','مکث'),exact=True).click()
   if route=='test':expect(p.locator('.connection-case')).to_have_count(28)
   if route=='backup':expect(p.locator('.realm-admin-tools .parity-card').first).to_be_visible()
   if route=='settings':expect(p.locator('.panel-admin form')).to_be_visible()
  assert max(widths)-min(widths)<=1,(W,widths)
  go('tunnels');
  if W<500:assert p.locator('.tunnel-mobile-list').is_visible();assert not p.locator('.tunnel-desktop-table').is_visible();p.locator('.tunnel-mobile-list .tunnel-name').first.click()
  else:p.locator('.tunnel-desktop-table .tunnel-name').first.click()
  expect(p.locator('.tunnel-workspace')).to_be_visible();expect(p.locator('.workspace-history-live')).to_be_visible(timeout=8000);assert p.locator('.measured-chart').count()==4
  for tab in [L('analytics','آمار'),L('logs','لاگ'),L('tools','عیب‌یابی'),L('config','تنظیمات'),L('overview','نمای کلی')]:
   p.locator('.workspace-tabs').get_by_role('button',name=tab,exact=True).click();p.wait_for_timeout(200);assert p.evaluate('document.documentElement.scrollWidth<=innerWidth+1');assert not err
  if W==393:p.screenshot(path='/tmp/mekrov028-integrated-detail.png')
  print('PASS',W,H,lang,theme,'10 routes width stable + 5 detail tabs + port and logs + actual history')
  ctx.close()
 b.close()
