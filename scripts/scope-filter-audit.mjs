#!/usr/bin/env node
// Scope filtering/copy regression over the real fixture server. Native CDP only.
// Run via TestScopeLiveFilterBrowser; no platform requests or scanner actions.
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const arg = (name, fallback) => { const i=process.argv.indexOf('--'+name); return i<0?fallback:process.argv[i+1]; };
const base=arg('base','http://127.0.0.1:18083');
const out=arg('out',join(tmpdir(),'huntdeck-scope-audit'));
const chromePath=arg('chrome',process.platform==='darwin'?'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome':'chromium');
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
await mkdir(out,{recursive:true,mode:0o700});
const profile=await mkdtemp(join(tmpdir(),'huntdeck-scope-chrome-'));
let chrome,ws,sid,id=0;
const pending=new Map(),checks=[];
const check=(name,pass,counts={})=>{ checks.push({name,pass:!!pass,...counts}); console.log(`${pass?'PASS':'FAIL'} ${name}`); };
try {
  chrome=spawn(chromePath,['--headless=new','--remote-debugging-port=0','--user-data-dir='+profile,'--no-first-run','about:blank'],{stdio:'ignore'});
  let launchError;chrome.on('error',()=>{launchError=true;});
  let port;
  for(let i=0;i<100;i++){if(launchError)throw new Error('Chrome could not start');try{port=Number((await readFile(join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0]);break;}catch{await wait(100);}}
  if(!port)throw new Error('Chrome did not start');
  const version=await(await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  ws=new WebSocket(version.webSocketDebuggerUrl);
  ws.onmessage=event=>{const m=JSON.parse(event.data),p=pending.get(m.id);if(p){pending.delete(m.id);clearTimeout(p.timer);m.error?p.reject(new Error('CDP failed: '+p.method)):p.resolve(m.result);}};
  await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
  const send=(method,params={},session=sid)=>new Promise((resolve,reject)=>{
    const call=++id,timer=setTimeout(()=>{pending.delete(call);reject(new Error('CDP timeout: '+method));},10000);
    pending.set(call,{resolve,reject,timer,method});ws.send(JSON.stringify({id:call,method,params,...(session?{sessionId:session}:{})}));
  });
  const {targetId}=await send('Target.createTarget',{url:'about:blank'});
  ({sessionId:sid}=await send('Target.attachToTarget',{targetId,flatten:true}));
  await send('Page.enable');await send('Runtime.enable');
  await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
  const ev=async expression=>{const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error('Browser probe failed');return r.result?.value;};
  const until=async expression=>{for(let i=0;i<80;i++){if(await ev(expression))return true;await wait(50);}return false;};
  const path='/programs/fake/acme?tab=scope';
  const nav=async query=>{
    await send('Page.navigate',{url:base+path+query});
    if(!await until("document.readyState==='complete' && !!document.querySelector('.scope-search input')"))throw new Error('Scope fixture did not load');
    await wait(100);
    // Capture the exact clipboard payload in this disposable browser; never
    // change the user's operating-system clipboard during regression checks.
    await ev(`Object.defineProperty(navigator,'clipboard',{configurable:true,value:{
      write:async items=>{window.__scopeCopied=await(await items[0].getType('text/plain')).text();},
      writeText:async text=>{window.__scopeCopied=text;}
    }})`);
  };
  const type=async query=>ev(`(()=>{const input=document.querySelector('.scope-search input[name=q]');input.value=${JSON.stringify(query)};input.dispatchEvent(new Event('input',{bubbles:true}));return document.querySelectorAll('#scope-rows tbody tr:not([hidden])').length;})()`);
  const exportState=async()=>ev(`(async()=>{
    const button=document.querySelector('.scope-bar [data-copy-url]'),link=document.querySelector('.scope-bar a[download]');
    const cu=new URL(button.dataset.copyUrl,location.href),du=new URL(link.href);
    const body=await(await fetch(cu)).text(),download=await(await fetch(du)).text();
    return {query:cu.searchParams.get('q')||'',downloadQuery:du.searchParams.get('q')||'',rows:body.trim()?body.trim().split('\\n'):[],same:body===download,params:Object.fromEntries(cu.searchParams)};
  })()`);
  const clickCopy=async()=>{
    await ev("window.__scopeCopied=null;document.querySelector('.scope-bar [data-copy-url]').scrollIntoView({block:'center',behavior:'instant'})");
    const p=await ev("(()=>{const r=document.querySelector('.scope-bar [data-copy-url]').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2};})()");
    for(const type of ['mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,...p,button:'left',clickCount:1});
    await until('window.__scopeCopied !== null');
    return ev("window.__scopeCopied?.trim().split('\\n').filter(Boolean)||[]");
  };
  await nav('&type=domain&since=7d&order=added');
  const initial=await ev("document.querySelectorAll('#scope-rows tbody tr').length");
  check('fixture exceeds the rendered page limit',initial===1000);
  for(const scenario of [
    {name:'typed alpha without Enter',query:'alpha.example.com',want:['alpha.example.com']},
    {name:'note query matches server semantics',query:'Unique policy note',want:['beta.example.com']},
    {name:'reserved characters survive URL encoding',query:'alpha+beta & café',want:['alpha.example.com']},
    {name:'zero matches never copies the previous targets',query:'zzzznomatch',want:[]},
    {name:'offscreen match is still included in export',query:'bulk-2004.example.com',want:['bulk-2004.example.com']},
  ]){
    const shown=await type(scenario.query),state=await exportState(),copied=await clickCopy();
    const same=actual=>JSON.stringify(actual.sort())===JSON.stringify([...scenario.want].sort());
    check(scenario.name,state.query===scenario.query&&state.downloadQuery===scenario.query&&state.same&&same(state.rows)&&same(copied),{previewRows:shown,exportRows:state.rows.length,clipboardRows:copied.length});
    check(scenario.name+': other filters survive',state.params.type==='domain'&&state.params.since==='7d'&&state.params.order==='added'&&state.params.tab==='scope'&&state.params.format==='txt');
  }
  await type('');const all=await exportState();
  check('clearing search exports every match beyond both HTML limits',all.rows.length===2007&&all.same&&!all.query,{exportRows:all.rows.length});
  // Column labels/badges must not match when assets and notes do not.
  const decorated=await type('domain');
  check('live matching excludes generated type labels',decorated===0,{previewRows:decorated});
  const updatedLinks=await ev("[...document.querySelectorAll('[data-scope-query-link]')].filter(a=>a.href).every(a=>new URL(a.href).searchParams.get('q')==='domain')");
  check('filter and ordering links carry the typed query',updatedLinks&&await ev("document.querySelectorAll('[data-scope-query-link]').length>0"));
  await nav('&show=out&type=url&since=7d&order=added');
  await type('outside');const outside=await exportState();
  check('out-of-scope export keeps scope and type',outside.params.show==='out'&&outside.params.type==='url'&&outside.params.since==='7d'&&outside.rows.length===1&&outside.rows[0]==='https://outside.example.com/path');
  await nav('&q=zzzznomatch');
  await type('alpha');const recovered=await exportState();
  check('search can change from a server-rendered empty state',recovered.query==='alpha'&&recovered.rows.length===1&&recovered.rows[0]==='alpha.example.com');
  const shot=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});
  await writeFile(join(out,'scope-empty-search.png'),Buffer.from(shot.data,'base64'),{mode:0o600});

  // Copy state is observed through real click events, delayed real fixture
  // responses and a controlled local 404. Clipboard writes stay inside Chrome.
  const prepareCopy=async(shape,mode='success',delay=250)=>{
    await nav('&q=alpha');
    await ev(`(()=>{
      const box=document.querySelector('.scope-bar'),btn=document.createElement('button');
      btn.type='button';btn.id='copy-lifecycle-probe';btn.className='button secondary';
      const icon='<svg class="i" aria-hidden="true"><use href="#i-copy"/></svg>';
      btn.innerHTML=${JSON.stringify(shape)}==='plain'?'Copy fixture':icon+(${JSON.stringify(shape)}==='label'?'<span class="label">Copy fixture</span>':'');
      btn.setAttribute('aria-label','Copy fixture');
      btn.dataset.copyUrl=${JSON.stringify(mode)}==='http-error'?'/__scope_copy_fixture_not_found':location.pathname+'?tab=scope&q=alpha&format=txt';
      box.append(btn);window.__copyOriginal=btn.innerHTML;window.__copyIcons=[...btn.querySelectorAll('svg')];
      window.__copyRequests=0;window.__copyFinished=0;window.__copyDelay=${delay};window.__copyUnhandled=0;
      window.addEventListener('unhandledrejection',e=>{window.__copyUnhandled++;e.preventDefault();});
      const realFetch=window.fetch.bind(window);
      window.fetch=(...args)=>{window.__copyRequests++;return Promise.all([realFetch(...args),new Promise(r=>setTimeout(r,window.__copyDelay))]).then(([response])=>response);};
      Object.defineProperty(navigator,'clipboard',{configurable:true,value:{
        write:async items=>{try{const value=await(await items[0].getType('text/plain')).text();if(${JSON.stringify(mode)}==='clipboard-error')throw new Error('fixture clipboard rejection');window.__scopeCopied=value;}finally{window.__copyFinished++;}},
        writeText:async value=>{try{if(${JSON.stringify(mode)}==='clipboard-error')throw new Error('fixture clipboard rejection');window.__scopeCopied=value;}finally{window.__copyFinished++;}}
      }});
    })()`);
  };
  const clickProbe=async()=>{
    await ev("document.getElementById('copy-lifecycle-probe').scrollIntoView({block:'center',behavior:'instant'})");
    const p=await ev("(()=>{const r=document.getElementById('copy-lifecycle-probe').getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2};})()");
    for(const type of ['mousePressed','mouseReleased'])await send('Input.dispatchMouseEvent',{type,...p,button:'left',clickCount:1});
  };
  const copyState=()=>ev(`(()=>{
    const b=document.getElementById('copy-lifecycle-probe');return{
      disabled:b.disabled,busy:b.getAttribute('aria-busy')==='true',restored:b.innerHTML===window.__copyOriginal,
      iconsPreserved:window.__copyIcons.every(icon=>b.contains(icon)),success:b.classList.contains('copied'),
      ariaRestored:b.getAttribute('aria-label')==='Copy fixture'&&!b.hasAttribute('aria-busy'),
      requests:window.__copyRequests,finished:window.__copyFinished,unhandled:window.__copyUnhandled,
      toastSuccess:[...document.querySelectorAll('[role="status"]')].some(el=>el.textContent===t('Copied')),
      toastError:[...document.querySelectorAll('[role="status"]')].some(el=>el.textContent===t("Couldn't copy"))
    };})()`);
  for(const shape of ['plain','label','icon']){
    for(const mode of ['success','http-error']){
      await prepareCopy(shape,mode);
      await clickProbe();const pendingState=await copyState();
      check(`${shape}/${mode}: copy is disabled and accessible while pending`,pendingState.disabled&&pendingState.busy&&pendingState.iconsPreserved);
      await clickProbe();
      await until('window.__copyFinished>0');await wait(80);
      const settled=await copyState();
      check(`${shape}/${mode}: duplicate pending click is ignored`,settled.requests===1,{requests:settled.requests});
      check(`${shape}/${mode}: outcome is accessible without a stale busy state`,!settled.disabled&&!settled.busy&&settled.iconsPreserved&&(mode==='success'?settled.toastSuccess:settled.toastError&&!settled.success));
      await wait(1600);const reset=await copyState();
      check(`${shape}/${mode}: original label icons and accessibility are restored`,reset.restored&&reset.iconsPreserved&&reset.ariaRestored&&!reset.disabled&&!reset.success&&reset.unhandled===0);
    }
  }
  await prepareCopy('label','clipboard-error');await clickProbe();
  await until('window.__copyFinished>0');await wait(80);const refused=await copyState();
  check('clipboard denial is reported without success styling or unhandled rejection',refused.toastError&&!refused.success&&!refused.busy&&!refused.disabled&&refused.unhandled===0);
  await wait(1600);check('clipboard denial restores original button',(await copyState()).restored);

  for(const mode of ['success','clipboard-error']){
    await prepareCopy('icon',mode);
    await ev("{const b=document.getElementById('copy-lifecycle-probe');delete b.dataset.copyUrl;b.dataset.copyText='fixture.example.com';}");
    await clickProbe();await until('window.__copyFinished===1');await wait(80);
    const direct=await copyState();
    check(`direct text/${mode}: clipboard outcome is handled`,direct.requests===0&&!direct.busy&&!direct.disabled&&direct.iconsPreserved&&direct.unhandled===0&&(mode==='success'?direct.toastSuccess:direct.toastError&&!direct.success));
    await wait(1600);check(`direct text/${mode}: button restores`,(await copyState()).restored&&(await copyState()).ariaRestored);
  }

  await prepareCopy('label');await clickProbe();await until('window.__copyFinished===1');await wait(80);
  await ev('window.__copyDelay=2000');await clickProbe();await wait(1600);
  const repeatedPending=await copyState();
  check('an older feedback timer cannot reset a newer pending copy',repeatedPending.disabled&&repeatedPending.busy&&repeatedPending.iconsPreserved);
  await until('window.__copyFinished===2');await wait(1600);const repeatedDone=await copyState();
  check('successive completed copies restore the original label',repeatedDone.restored&&repeatedDone.ariaRestored&&!repeatedDone.disabled&&!repeatedDone.success&&repeatedDone.requests===2&&repeatedDone.unhandled===0);

  // A real response held past the deadline must release the control; its late
  // completion must not replace the feedback from a subsequent successful copy.
  await prepareCopy('label','success',17000);await clickProbe();await wait(15300);
  const timedOut=await copyState();
  check('a stalled copy releases its busy state with an accessible failure',!timedOut.disabled&&!timedOut.busy&&timedOut.toastError&&!timedOut.success);
  await ev('window.__copyDelay=250');await clickProbe();await until('window.__copyFinished===1');await wait(1900);
  const afterLate=await copyState();
  check('late completion cannot overwrite a newer result or its restored label',afterLate.restored&&afterLate.ariaRestored&&!afterLate.disabled&&!afterLate.busy&&!afterLate.success&&afterLate.finished===2&&afterLate.unhandled===0);
}catch(error){check('audit completed without infrastructure failure',false);console.error(error instanceof Error?error.message:'Audit failed');}
finally{
  for(const p of pending.values())clearTimeout(p.timer);ws?.close();
  if(chrome&&chrome.exitCode===null){chrome.kill();await Promise.race([new Promise(resolve=>chrome.once('exit',resolve)),wait(1500)]);if(chrome.exitCode===null)chrome.kill('SIGKILL');}
  await rm(profile,{recursive:true,force:true,maxRetries:3});
  const failed=checks.filter(c=>!c.pass).length;
  await writeFile(join(out,'report.json'),JSON.stringify({passed:checks.length-failed,failed,checks},null,2)+'\n',{mode:0o600});
  console.log(`${checks.length-failed} passed, ${failed} failed; evidence: ${out}`);if(failed)process.exitCode=1;
}
