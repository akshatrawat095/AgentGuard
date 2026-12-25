// Run after npm run build. The production UI runs in Chrome with a mocked Tauri bridge.
import {execFileSync} from 'node:child_process';
import {readFileSync, writeFileSync, mkdtempSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';

async function scenario(authorized) {
  const sessions = ['codex','python'].map(id => ({
    id, agent:id, workspace:'/test/'+id, started_at:1, status:'running', ended_at:null
  }));
  const prompt = {id:'p',session_id:'python',method:'POST',host:'toast-test.invalid',path:'/demo',reason:'Test',secret_hits:0};
  let pending=[prompt], fail=true, decisions=[], delayStatus=false, releaseStatus, releaseDecision, calls=[];
  window.__TAURI_INTERNALS__ = {
    transformCallback: () => 1,
    invoke: async (cmd,args) => {
      if(cmd==='get_boot_config') return {mode:'mission-control',session_id:'codex',can_approve:authorized};
      if(cmd==='plugin:event|listen') return 1;
      if(cmd==='fetch_status') {
        const snapshot={sessions,pending,active_sessions:2,security_events:[]};
        if(delayStatus) {
          delayStatus=false;
          await new Promise(resolve=>{releaseStatus=resolve});
        }
        return snapshot;
      }
      if(cmd==='fetch_timeline') return {session:sessions.find(s=>s.id===args.sessionId),turns:[],http_calls:calls,checkpoints:[],mcp_frames:[],security_events:[]};
      if(cmd==='resolve_approval') {
        decisions.push(args);
        if(fail) throw 'Rejected by test supervisor';
        if(args.id==='p') await new Promise(resolve=>{releaseDecision=resolve});
        pending=[];
        return;
      }
      throw Error(cmd);
    }
  };
  const check=(ok,msg)=>{if(!ok)throw Error(msg)};
  const text=()=>document.body.innerText;
  const wait=()=>new Promise(r=>setTimeout(r,150));
  const click=async label=>{
    const button=[...document.querySelectorAll('button')].find(b=>b.textContent.includes(label));
    check(button,'Missing button '+label);
    button.click();
    await wait();
  };
  await wait();
  check(text().includes('Codex')&&!text().includes(prompt.host),'Wrong session');
  await click('Python');
  check(text().includes(prompt.host),'Missing owned prompt');
  await click('Codex');
  check(!text().includes(prompt.host),'Prompt leaked across sessions');
  await click('Action Paused');
  check(text().includes(prompt.host),'Paused shortcut');
  if(!authorized){
    check(text().includes('only view approvals')&&!text().includes('Allow Once')&&!decisions.length,'Unauthenticated actions');
    pending=[];
    await new Promise(r=>setTimeout(r,3200));
    check(!text().includes(prompt.host),'Stale prompt after external decision');
  }else{
    await click('Block 403');
    check(text().includes('Rejected by test supervisor')&&text().includes(prompt.host),'Silent failure');
    fail=false;
    delayStatus=true;
    await click('Refresh');
    const before=decisions.length;
    await click('Block 403');
    await click('Allow Once');
    check(decisions.length===before+1 && decisions.at(-1).action==='block_and_mock403','Duplicate decision');
    releaseDecision();
    await wait();
    releaseStatus();
    await wait();
    check(!text().includes(prompt.host),'Late refresh restored a resolved prompt');
    calls=[{...prompt,id:1,ts:1,turn_id:null,status:403,decision:'blocked_403'}];
    await new Promise(r=>setTimeout(r,500));
    check(text().includes('Blocked 403'),'Late HTTP result missing from timeline');
    calls=[];
    for(const [label,action] of [['Allow Once','allow_once'],['Read-Only','allow_read_only_for_host'],['Block 403','block_and_mock403'],['Kill','kill_and_rewind'],['Dismiss','block_and_mock403']]){
      pending=[{...prompt,id:label,client_timed_out:label==='Dismiss'}];
      await click('Refresh');
      if(label==='Dismiss')check(!text().includes('Allow Once'),'Expired approval');
      await click(label);
      await click('Refresh');
      check(decisions.at(-1).action===action&&decisions.at(-1).id===label&&!text().includes(prompt.host),'Decision '+label);
    }
  }
}
const tmp=mkdtempSync(join(tmpdir(),'ag-console-'));
try{
  const file=join(tmp,'index.html');
  const dist=new URL('./dist/',import.meta.url);
  const bundle=readFileSync(new URL('index.html',dist),'utf8').match(/src="\/(assets\/[^"]+\.js)"/)[1];
  writeFileSync(join(tmp,'app.js'),readFileSync(new URL(bundle,dist)));
  for(const auth of [false,true]){
    writeFileSync(file,`<div id="root"></div><script> (${scenario})(${auth}).then(()=>document.title="PASS").catch(e=>document.title=String(e))</script><script type="module" src="app.js"></script>`);
    const html=execFileSync(process.env.CHROME || (process.platform==='win32'?'C:/Program Files/Google/Chrome/Application/chrome.exe':'google-chrome'),
      ['--headless','--disable-gpu','--disable-background-networking','--allow-file-access-from-files','--user-data-dir='+join(tmp,'profile'), '--virtual-time-budget=7000','--dump-dom',pathToFileURL(file).href],{encoding:'utf8',timeout:45000});
    assert.equal(html.match(/<title>(.*?)<\/title>/)?.[1],'PASS',html.slice(0,400));
    console.log(auth?'Authorized console passed':'Standalone console passed');
  }
}finally{rmSync(tmp,{recursive:true,force:true,maxRetries:5})}
