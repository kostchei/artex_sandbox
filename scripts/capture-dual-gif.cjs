const {chromium}=require(process.env.PLAYWRIGHT_CORE_PATH||'playwright-core');
const fs=require('fs'),http=require('http'),path=require('path'),assert=require('assert/strict');
const root=path.resolve(__dirname,'..');
const mode=process.env.DUAL_MODE||'baseline';
const output=path.resolve(__dirname,mode==='baseline'?'../../.gif_capture_dual':`../../.gif_capture_dual_${mode}`);fs.mkdirSync(output,{recursive:true});
(async()=>{
let server;let url=process.env.DUAL_URL;
if(!url){
 server=http.createServer((req,res)=>{const u=decodeURIComponent(req.url.split('?')[0]);const f=path.join(root,u==='/'?'index.html':u);
 if(!f.startsWith(root+path.sep)){res.writeHead(403);res.end();return;}
 fs.readFile(f,(e,d)=>{res.statusCode=e?404:200;res.setHeader('Content-Type',f.endsWith('.css')?'text/css':f.endsWith('.js')?'text/javascript':f.endsWith('.json')?'application/json':f.endsWith('.html')?'text/html':'application/octet-stream');res.end(e?'missing':d);});});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));url=`http://127.0.0.1:${server.address().port}/dual.html`;
}
const browser=await chromium.launch({headless:true,executablePath:process.env.EDGE_PATH||'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'});
try{const page=await browser.newPage({viewport:{width:2880,height:1620},deviceScaleFactor:1});const errors=[];page.on('pageerror',e=>errors.push(e.message));
await page.goto(url);await page.waitForFunction(()=>!document.getElementById('run').disabled);
await page.selectOption('#duration','30');
await page.click(`[data-mode="${mode}"]`);
const data=await page.evaluate(()=>{const end=prepare();const states=frames.map(f=>f.contentWindow.comparison.state());return {end,estates:states.map(s=>s.estate),lanes:states.map(s=>s.lanes)};});
assert.deepEqual(data.estates[0],data.estates[1]);assert(data.estates[0].assets.length>=13&&data.estates[0].assets.length<=80);assert.deepEqual(data.lanes,[1,3]);
for(let i=0;i<=145;i++){
 await page.evaluate(({i,end})=>{frames.forEach(f=>f.contentWindow.comparison.advance(end*i/145));status.textContent=describe()+(i===145?' · Both complete':'');},{i,end:data.end});
 await page.screenshot({path:path.join(output,`${String(i).padStart(3,'0')}.png`)});
 if(i%25===0)console.log(`Captured ${i}/145`);
}
assert.deepEqual(errors,[]);assert(await page.evaluate(()=>frames.every(f=>f.contentWindow.comparison.state().done)));
fs.writeFileSync(path.join(output,'manifest.json'),JSON.stringify({frames:146,seed:data.estates[0].seed,assets:data.estates[0].assets.length,mode,durationMs:30000,end:data.end},null,2));
}finally{await browser.close();if(server)await new Promise(r=>server.close(r));}})().catch(e=>{console.error(e);process.exitCode=1});
