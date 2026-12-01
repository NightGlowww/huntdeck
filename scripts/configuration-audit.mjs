#!/usr/bin/env node
// Native Chrome/CDP only, against TestConfigurationBrowser's synthetic fixture.
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const flag=(name,fallback)=>{const i=process.argv.indexOf('--'+name);return i<0?fallback:process.argv[i+1];};
const base=flag('base',''),model=flag('model',''),out=flag('out',join(tmpdir(),'huntdeck-configuration-audit'));
if(!base.startsWith('http://127.0.0.1:')||!model.startsWith('http://127.0.0.1:'))throw new Error('A loopback fixture is required');
await mkdir(out,{recursive:true,mode:0o700});
const profile=await mkdtemp(join(tmpdir(),'huntdeck-configuration-chrome-'));
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const checks=[],pending=new Map();
let chrome,ws,sid,seq=0,external=0;
const check=(name,pass)=>{checks.push({name,pass:!!pass});console.log(`${pass?'PASS':'FAIL'} ${name}`);if(!pass)throw new Error(name);};
try {
 chrome=spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',['--headless=new','--remote-debugging-port=0','--user-data-dir='+profile,'--no-first-run','about:blank'],{stdio:'ignore'});
 let port;
 for(let i=0;i<100;i++){try{port=Number((await readFile(join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0]);break;}catch{await wait(100);}}
 if(!port)throw new Error('Chrome did not start');
 const version=await(await fetch(`http://127.0.0.1:${port}/json/version`)).json();
 ws=new WebSocket(version.webSocketDebuggerUrl);
 ws.onmessage=event=>{const m=JSON.parse(event.data),p=pending.get(m.id);if(p){pending.delete(m.id);clearTimeout(p.timer);m.error?p.reject(new Error('CDP '+p.method)):p.resolve(m.result);}if(m.method==='Network.requestWillBeSent'){const url=m.params.request.url;if(!url.startsWith(base+'/')&&!url.startsWith('data:')&&!url.startsWith('about:'))external++;}};
 await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
 const send=(method,params={},session=sid)=>new Promise((resolve,reject)=>{const id=++seq,timer=setTimeout(()=>{pending.delete(id);reject(new Error('CDP timeout '+method));},12000);pending.set(id,{resolve,reject,timer,method});ws.send(JSON.stringify({id,method,params,...(session?{sessionId:session}:{})}));});
 const {targetId}=await send('Target.createTarget',{url:'about:blank'});
 ({sessionId:sid}=await send('Target.attachToTarget',{targetId,flatten:true}));
 await send('Page.enable');await send('Runtime.enable');await send('Network.enable');
 const ev=async expression=>{const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error('Browser evaluation failed');return r.result?.value;};
 const until=async expression=>{for(let i=0;i<120;i++){if(await ev(expression))return true;await wait(100);}return false;};
 const state=()=>ev("fetch('/__configuration/state').then(r=>r.json())");
 const control=action=>ev(`fetch('/__configuration/${action}',{method:'POST'}).then(r=>r.ok)`);
 const viewport=async (width,height=900)=>{await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:width<700});await wait(150);};
 const navigate=async path=>{await send('Page.navigate',{url:base+path});if(!await until("document.readyState==='complete' && !!document.querySelector('main')"))throw new Error('Fixture page did not load');await wait(150);};
 const fill=async(name,value)=>ev(`(()=>{const e=document.querySelector('[name=${JSON.stringify(name)}]');if(!e)throw new Error('field missing');e.value=${JSON.stringify(value)};e.dispatchEvent(new Event(e.tagName==='SELECT'?'change':'input',{bubbles:true}));})()`);
 const click=async selector=>{
  await ev(`document.querySelector(${JSON.stringify(selector)})?.scrollIntoView({block:'center',behavior:'instant'})`);await wait(60);
  const p=await ev(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}),r=e?.getBoundingClientRect();return r&&r.width&&r.height?{x:r.x+r.width/2,y:r.y+r.height/2}:null;})()`);if(!p)throw new Error('Control not visible');
  for(const type of ['mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,...p,button:'left',clickCount:1});await wait(120);
 };
 const shot=async name=>{const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await writeFile(join(out,name+'.png'),Buffer.from(r.data,'base64'),{mode:0o600});};
 const apply=async()=>{check('fixture safely applies stored configuration',await control('apply'));await wait(3400);};
 if(flag('section','all')==='application') {
  const back='/scan?program=fake%2Facme&target=*.acme.example&from=%2Fqueue%3Fone%3D1';
  await viewport(390,844);await navigate('/settings?tab=accounts&from='+encodeURIComponent(back));
  await ev("document.cookie='hd_lang=zh;path=/';location.reload()");await until("document.readyState==='complete' && !!document.querySelector('#config-gobugfree')");await wait(150);
  check('accounts retain platform and service connections without application controls',await ev("!!document.querySelector('#config-gobugfree')&&!!document.querySelector('#config-network')&&!!document.querySelector('#config-scan')&&!document.querySelector('#config-access')&&!document.querySelector('[name=HUNTDECK_LANGUAGE]')"));
  await click('.ptabs a[href*=application]');await until("new URLSearchParams(location.search).get('tab')==='application'&&!!document.querySelector('#config-access')");
  check('application tab keeps the selected workflow',await ev(`new URLSearchParams(location.search).get('from')===${JSON.stringify(back)}`));
  check('application settings show access first and only the five application groups',await ev("JSON.stringify([...document.querySelectorAll('.acct-grid > .acct')].map(e=>e.id))===JSON.stringify(['acct-access','acct-display','acct-browser','acct-sources','acct-deployment'])"));
  check('access password is reachable in the first mobile screen',await ev("(()=>{const r=document.querySelector('[name=HUNTDECK_PASSWORD]').getBoundingClientRect();return r.top>0&&r.bottom<innerHeight;})()"));
  check('mobile application settings fit the viewport',await ev('document.documentElement.scrollWidth<=391'));await shot('application-390');
  await viewport(1280);await ev('window.scrollTo(0,0)');check('desktop application settings fit the viewport',await ev('document.documentElement.scrollWidth<=1281'));await shot('application-1280');
  await viewport(390,844);await fill('HUNTDECK_PASSWORD','fixture access password');await fill('confirm_HUNTDECK_PASSWORD','different');await click('#config-access button[type=submit]');
  check('password errors stay in the application tab with the draft',await until("document.querySelector('#config-access [data-config-feedback]').classList.contains('bad')")&&await ev("new URLSearchParams(location.search).get('tab')==='application'&&document.querySelector('[name=HUNTDECK_PASSWORD]').value==='fixture access password'"));
  await fill('confirm_HUNTDECK_PASSWORD','fixture access password');await click('#config-access button[type=submit]');await until("location.search.includes('accounts-saved')&&document.readyState==='complete'");
  check('saving access settings returns to the application tab and original selection',await ev(`new URLSearchParams(location.search).get('tab')==='application'&&new URLSearchParams(location.search).get('from')===${JSON.stringify(back)}`));
  await control('apply');check('password application opens sign-in',await until("location.pathname==='/login'"));
  await ev("document.querySelector('[name=password]').value='fixture access password'");await click('form button[type=submit]');
  check('sign-in restores application settings and the selected workflow',await until("location.pathname==='/settings'&&document.readyState==='complete'")&&await ev(`new URLSearchParams(location.search).get('tab')==='application'&&new URLSearchParams(location.search).get('from')===${JSON.stringify(back)}`));
  await fill('HUNTDECK_LANGUAGE','zh');await click('#config-display button[type=submit]');await until("location.search.includes('accounts-saved')&&document.readyState==='complete'");
  check('application preference save stays on its own tab',await ev("new URLSearchParams(location.search).get('tab')==='application'&&location.hash==='#acct-display'&&document.querySelector('[name=HUNTDECK_LANGUAGE]').value==='zh'"));
  await apply();
 } else {
 const saveGBF='#config-gobugfree button[name=connect]';
 await viewport(390);await navigate('/settings?tab=accounts');
 await ev("document.cookie='hd_lang=zh;path=/';location.reload()");await until("document.readyState==='complete' && !!document.querySelector('#config-gobugfree')");await wait(250);
 check('mobile settings fit the viewport',await ev('document.documentElement.scrollWidth<=391'));
 if(await ev("!!document.querySelector('[data-acct-pick=gobugfree]')"))await click('[data-acct-pick="gobugfree"]');
 check('normal configuration copy contains no environment instructions',await ev("!(/\\.env|GBF_EMAIL|INS_TOKEN|HUNTDECK_PASSWORD/.test(document.body.innerText))"));
 check('stored secondary login is hidden without losing its values',await ev("document.querySelector('#config-gobugfree [data-connection-panel=login]').hidden"));
 await ev("document.querySelector('#config-gobugfree .acct-more').open=true");
 await fill('GBF_RATE','2');await click(saveGBF);
 await until("location.search.includes('accounts-saved') && document.readyState==='complete'");
 let s=await state();check('native save submits advanced edits and preserves both stored credentials',s.rate===2&&s.preserved&&s.pending);
 check('saved configuration is not presented as already applied',await ev("document.querySelector('#acct-gobugfree').dataset.configState==='Waiting to apply'"));
 await control('fault?on=1');
 check('failed application status stops indefinite waiting',await until("document.querySelector('[data-restart-retry]')?.hidden===false"));
 await control('fault?on=0');await click('[data-restart-retry]');await apply();
 s=await state();check('connection is checked after applying',s.checks===1&&!s.pending);
 await click(saveGBF);await until("location.search.includes('accounts-reconnecting')");s=await state();check('same-value Save and connect requests a fresh check',s.pending&&s.preserved);
 await apply();s=await state();check('same-value reconnect executes the queued check',s.checks===2);
 await click('#config-gobugfree .acct-disconnect > summary');await click('#config-gobugfree button[name=disconnect]');
 await until("location.search.includes('accounts-disconnected')");s=await state();check('native disconnect submits its action and keeps advanced tuning',s.auth_empty&&s.rate===2&&s.pending);
 await apply();
 await fill('GBF_EMAIL','browser@example.com');await fill('GBF_PASSWORD','  fixture browser password  ');
 await ev("document.querySelector('#config-gobugfree .acct-more').open=true");await fill('GBF_RATE','900');await click(saveGBF);
 check('validation errors keep the typed secret only in the browser',await until("document.querySelector('#config-gobugfree [data-config-feedback]').classList.contains('bad')")&&await ev("document.querySelector('[name=GBF_PASSWORD]').value==='  fixture browser password  '&&document.querySelector('[name=GBF_EMAIL]').value==='browser@example.com'"));
 s=await state();check('invalid input never partially persists',s.auth_empty&&s.rate===2);
 await shot('mobile-validation');await fill('GBF_RATE','3');await click(saveGBF);await until("location.search.includes('accounts-saved') && document.readyState==='complete'");s=await state();check('platform passwords preserve their exact bytes',s.login_saved&&s.rate===3);
 await apply();check('missing two-step verification gives an actionable localized message',await ev("document.querySelector('#acct-gobugfree .signin-why')?.innerText.includes('两步验证')&&!document.querySelector('#acct-gobugfree').innerText.includes('GBF_TOTP_SECRET')"));
 await click('#acct-gobugfree .signin-why a');await wait(350);await fill('GBF_TOTP_SECRET','JBSWY3DPEHPK3PXP');await click(saveGBF);await until("location.search.includes('accounts-saved') && document.readyState==='complete'");await apply();
 check('saving a two-step verification key restores the connection',await ev("document.querySelector('#acct-gobugfree').dataset.configState==='Connected'"));
 await navigate('/llm');await fill('HUNTDECK_AI_BASE_URL',model);await fill('HUNTDECK_AI_MODEL','fixture-model');await fill('HUNTDECK_AI_KEY','fixture-model-key');
 check('model fields belong to the real save form',await ev("['HUNTDECK_AI_BASE_URL','HUNTDECK_AI_MODEL','HUNTDECK_AI_KEY'].every(n=>document.querySelector('[name='+n+']').form.id==='llm-save')"));
 await click('#llm-save button[type=submit]');await until("location.pathname==='/llm'&&location.search.includes('accounts-saved')");s=await state();check('native model save persists all fields and returns to the model',s.model_saved&&s.pending);
 check('model testing waits for applied settings',await ev("document.querySelector('[form=llm-test]').disabled"));await apply();
 await click('[form=llm-test]');await until("location.search.includes('checked=1')");s=await state();check('model test calls only the configured fake service',s.model_calls===1&&s.external===0);
 await viewport(1280);await navigate('/settings?tab=accounts');check('desktop configuration has no horizontal overflow',await ev('document.documentElement.scrollWidth<=1281'));await shot('desktop-settings');
 check('decision provider remains in functional connections',await ev("document.querySelector('[name=HUNTDECK_DECISION_PROVIDER]')?.tagName==='SELECT'"));
 await navigate('/settings?tab=application');check('language, diagnostics and browser modes use choice controls',await ev("['HUNTDECK_LANGUAGE','HUNTDECK_LOG_LEVEL','HUNTDECK_LOG_FORMAT','HUNTDECK_VNC'].every(n=>document.querySelector('[name='+n+']')?.tagName==='SELECT')"));
 await viewport(390);await fill('HUNTDECK_PASSWORD','fixture access password');await fill('confirm_HUNTDECK_PASSWORD','different');await click('#config-access button[type=submit]');
 check('password confirmation errors preserve the draft',await until("document.querySelector('#config-access [data-config-feedback]').classList.contains('bad')")&&await ev("document.querySelector('[name=HUNTDECK_PASSWORD]').value==='fixture access password'"));
 await fill('confirm_HUNTDECK_PASSWORD','fixture access password');await click('#config-access button[type=submit]');await until("location.search.includes('accounts-saved')");s=await state();check('a changed access password remains pending until application',s.password_saved&&s.pending&&await ev("document.querySelector('#acct-access').dataset.configState==='Waiting to apply'"));
 await control('apply');check('password application leads to sign-in, not an endless restart spinner',await until("location.pathname==='/login'"));
 await ev("document.querySelector('[name=password]').value='fixture access password'");await click('form button[type=submit]');
 check('sign-in returns to application settings',await until("location.pathname==='/settings'&&new URLSearchParams(location.search).get('tab')==='application'&&document.readyState==='complete'"));
 await shot('mobile-settings');
 }
 check('browser made no external request',external===0);
 const failed=checks.filter(x=>!x.pass);await writeFile(join(out,'report.json'),JSON.stringify({passed:checks.length-failed.length,failed:failed.length,checks,external_requests:external},null,2),{mode:0o600});
 console.log(`${checks.length-failed.length} passed, ${failed.length} failed`);if(failed.length)process.exitCode=1;
} catch(error) {
 await writeFile(join(out,'report.json'),JSON.stringify({passed:checks.filter(x=>x.pass).length,failed:checks.filter(x=>!x.pass).length,checks,error:String(error)},null,2),{mode:0o600});throw error;
} finally {
 for(const p of pending.values())clearTimeout(p.timer);
 ws?.close();chrome?.kill('SIGTERM');await wait(250);await rm(profile,{recursive:true,force:true});
}
