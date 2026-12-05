const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const fs=require('node:fs');
const http=require('node:http');
const https=require('node:https');
const os=require('node:os');
const path=require('node:path');
const {chromium}=require(process.env.PLANNER_PLAYWRIGHT_MODULE||'playwright');
const [origin,backend,pds,did]=process.argv.slice(2);

async function run(){
 const fixture=fs.mkdtempSync(path.join(os.tmpdir(),'planner-workspace-tls-'));
 let proxy,browser;
 try{
  const key=path.join(fixture,'key'),cert=path.join(fixture,'cert');
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
   '-subj','/CN=127.0.0.1','-keyout',key,'-out',cert],{stdio:'ignore'});
  proxy=https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(incoming,outgoing)=>{
   const request=http.request(backend+incoming.url,{method:incoming.method,headers:incoming.headers},response=>{
    outgoing.writeHead(response.statusCode,response.headers);response.pipe(outgoing);
   });
   request.on('error',()=>outgoing.writeHead(502).end());
   incoming.pipe(request);
  });
  await new Promise((resolve,reject)=>{
   proxy.once('error',reject);
   proxy.listen(Number(new URL(origin).port),'127.0.0.1',resolve);
  });
  browser=await chromium.launch({executablePath:process.env.PLANNER_CHROME_PATH});
  const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:390,height:844}});
  await context.route(pds+'/authorize?*',async route=>{
   const state=await(await fetch(backend+'/__fixture/pds-state')).text();
   const callback=new URL('/oauth/atproto/callback',origin);
   callback.search=new URLSearchParams({state,iss:pds,code:'synthetic-pds-code'});
   await route.fulfill({status:303,headers:{location:callback.href}});
  });
  const page=await context.newPage();
  page.setDefaultTimeout(6000);
  await page.goto(origin+'/home');
  await page.getByLabel('AT Protocol handle or DID').fill(did);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('button',{name:'Open Planner',exact:true}).click();
  await page.getByRole('heading',{name:'Today',exact:true}).waitFor();
  assert.ok(await page.getByLabel('Planner token').isHidden());
  await page.goto(origin+'/today');
  await page.getByLabel('New task').fill('Native hosted workspace task');
  await page.getByRole('button',{name:'Add task',exact:true}).click();
  await page.locator('#tasks').getByText('Native hosted workspace task',{exact:false}).waitFor();
  await page.reload();
  await page.locator('#tasks').getByText('Native hosted workspace task',{exact:false}).waitFor();
  await page.getByRole('button',{name:'Sign out',exact:true}).click();
  await page.getByRole('button',{name:'Sign in',exact:true}).waitFor();
 }finally{
  if(browser)await browser.close();
  if(proxy)proxy.close();
  fs.rmSync(fixture,{recursive:true,force:true});
 }
}
run().catch(error=>{console.error(error);process.exitCode=1});
