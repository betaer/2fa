const fs=require('fs'),vm=require('vm'),assert=require('assert/strict'),{createHash}=require('crypto')
const html=fs.readFileSync('docs/review.html','utf8')
const el=()=>({dataset:{},querySelector:()=>({}),children:[],textContent:'',value:'',classList:{remove(){},toggle(){}},setAttribute(name,value){this[name]=value},prepend(node){this.children.unshift(node)},removeAttribute(name){delete this[name]},focus(){},append(...nodes){this.children.push(...nodes)},replaceChildren(){this.children=[]},showModal(){this.open=true},close(){this.open=false}})
const dom=Object.fromEntries([...html.matchAll(/ id="(\w+)"/g)].map(m=>[m[1],el()]))
for(const [,tag,id] of html.matchAll(/<(input|select|textarea) [^>]*?id="(\w+)"/g))dom[id].tagName=tag.toUpperCase()
// Capture the actual QR raster before the browser encodes it as PNG.
let raster
function testCanvas(){
 const canvas=el()
 let x0=0,y0=0
 const ctx={
  translate(x,y){x0+=x;y0+=y},
  fillRect(x,y,w,h){
   const data=raster.data
   for(let i=0;i<h;i++){
    const start=4*((y0+y+i)*canvas.width+x0+x)
    data.fill(255,start,start+4*w)
    if(this.fillStyle==='black')for(let j=start;j<start+4*w;j+=4)data.fill(0,j,j+3)
   }
  }
 }
 canvas.getContext=()=>{
  raster={width:canvas.width,height:canvas.height,data:new Uint8ClampedArray(canvas.width*canvas.height*4)}
  return ctx
 }
 canvas.toBlob=(cb,type)=>{assert.equal(type,'image/png');cb(new Blob([raster.data],{type}))}
 return canvas
}
const listeners={},modes=['text','image','multi'].map(mode=>({...el(),dataset:{mode}}))
const document={createElement:tag=>tag==='canvas'?testCanvas():el(),querySelectorAll:()=>modes,getElementById:id=>dom[id],addEventListener(k,v,capture){listeners[capture?'capture:'+k:k]=v}}
let copied,now=59000
const context=vm.createContext({document,window:document,navigator:{clipboard:{async writeText(v){copied=v}}},URL,URLSearchParams,crypto,Date:{now:()=>now},setInterval:()=>{},setTimeout:()=>{},clearTimeout:()=>{}})
const run=x=>vm.runInContext(x,context)
for(const x of html.matchAll(/<script>([\s\S]*?)<\/script>/g)){
 assert(html.includes("'sha256-"+createHash('sha256').update(x[1]).digest('base64')+"'"))
 run(x[1])
}
// Simulate the document capture handler, target, then bubbling paste handler.
const imageFile={type:'image/png',size:1024}
function paste({target={},text='',files=[],cancelled=false}={}){
 const e={target,defaultPrevented:cancelled,preventDefault(){this.defaultPrevented=true},
  clipboardData:{files,getData:type=>type==='text/plain'?text:''}}
 listeners['capture:paste'](e)
 target.onpaste?.(e)
 listeners.paste(e)
 return e.defaultPrevented
}
async function wait(){
 for(let i=0;i<100;i++){
  if(run('!one || one.value || mode==="multi"'))break
  await new Promise(r=>setTimeout(r,5))
 }
 await new Promise(r=>setTimeout(r,10))
}
;(async()=>{
 assert(dom.copy.disabled)
 const checkToggle=()=>{
  assert(dom.advanced.hidden)
  assert.equal(dom.toggleAdvanced['aria-expanded'],'false')
  dom.toggleAdvanced.onclick()
  assert(!dom.advanced.hidden)
  assert.equal(dom.toggleAdvanced['aria-expanded'],'true')
 }
 assert.match(html,/id="toggleAdvanced"[^>]+aria-controls="advanced"/)
 assert.match(html,/id="add"[^]*id="advanced"[^]*id="list"/)
 assert.match(html,/id="periodBox"[^]*id="counterBox"[^]*id="imageLinkBox"[^]*id="paramActions"/)
 checkToggle()
 dom.toggleAdvanced.onclick()
 assert(dom.advanced.hidden)
 assert.match(html,/id="file"[^>]+accept="[^"]*image\/gif/)
 assert(dom.generated.hidden && !dom.empty.hidden)
 assert.equal(dom.result.dataset.state,'idle')
 assert.match(dom.prompt.textContent,/粘贴密钥/)
 assert(!dom.issuer && !dom.username)
 const key='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
 assert(!paste({files:[imageFile]}))
 assert.equal(run('mode'),'text')
 assert(!paste({target:dom.secret,files:[imageFile],text:key}))
 assert.equal(run('mode'),'text')
 assert(!paste({text:'unrelated clipboard text'}))
 assert(!paste({text:key+'\n'+key}))
 assert.equal(dom.secret.value,'')
 assert(paste({files:[imageFile],text:key}))
 run('parse()');await wait()
 assert.equal(dom.secret.value,key)
 assert(!paste({text:'other',files:[imageFile]}))
 assert.equal(dom.secret.value,key)
 assert.equal(run('mode'),'text')
 assert(!dom.generated.hidden && dom.empty.hidden)
 assert.equal(dom.code.textContent,'287 082');assert.match(dom.time.textContent,/1 秒/)
 await dom.copy.onclick();assert.equal(copied,'287082')
 now=60000;await dom.copy.onclick();await wait()
 assert.notEqual(dom.code.textContent,'287 082');assert.equal(copied,'287082')
 dom.digits.value='8';now=59000;dom.digits.oninput();await wait()
 assert.equal(dom.code.textContent,'9428 7082')
 assert.match(html,/<a id="downloadQR"[^>]*download="2FA-betaer\.github\.io\.png" hidden>/)
 const noDownload=()=>{assert(dom.downloadQR.hidden);assert.equal(dom.downloadQR.href,undefined)}
 const checkQR=async()=>{
  dom.qr.onclick();assert(dom.modal.open);noDownload();await dom.confirm.onclick()
  assert(!dom.downloadQR.hidden)
  assert.equal(dom.downloadQR.href,dom.qrImage.src)
  assert(dom.qrImage.src.startsWith('blob:'))
  const {width,data}=raster
  const margin=6*8
  for(let y=0;y<width;y++){
   const sides=y<margin||y>=width-margin?width:margin
   const line=data.subarray(4*y*width,4*(y+1)*width)
   assert(line.subarray(0,sides*4).every(c=>c===255))
   assert(line.subarray(-sides*4).every(c=>c===255))
  }
  assert.equal(data[(margin*width+margin)*4],0)
  const uri=run('one.config.uri')
  assert.equal(context.jsQR(raster.data,raster.width,raster.height).data,uri)
  return uri
 }
 assert.equal(new URL(await checkQR()).pathname,'/betaer.github.io')
 const lastURL=dom.downloadQR.href
 dom.cancel.onclick();noDownload()
 assert.equal(require('node:buffer').resolveObjectURL(lastURL),undefined)
 dom.qr.onclick()
 const pendingQR=dom.confirm.onclick()
 dom.cancel.onclick();await pendingQR;noDownload()
 const uri='otpauth://totp/Alice?secret='+key+'&issuer=Example&digits=8'
 dom.secret.value=uri;dom.secret.oninput();run('parse()');await wait()
 assert.equal(new URL(run('one.config.uri')).searchParams.get('issuer'),'Example')
 dom.digits.value='7';dom.digits.oninput();await wait()
 assert.equal(run('one.config.username'),'Alice')
 assert.equal(run('one.config.issuer'),'Example')
 assert.equal(new URL(await checkQR()).pathname,'/Example:Alice')
 dom.clear.onclick();assert(dom.copy.disabled);assert(!dom.modal.open);noDownload()
 const put=async s=>{dom.secret.value=s;dom.secret.oninput();run('parse()');await wait()}
 await put('otpauth://hotp/User?secret='+key+'&counter=0&digits=7')
 assert.equal(dom.code.textContent,'475 5224')
 assert.equal(dom.counter.value,'0')
 assert.equal(dom.advance.hidden,false)
 await dom.copy.onclick();assert.equal(dom.counter.value,'0')
 dom.advance.onclick();await wait()
 assert.equal(dom.counter.value,'1')
 assert.equal(dom.code.textContent,'428 7082')
 await put('steam://'+key)
 assert.equal(dom.code.textContent,'PV9M4')
 assert(dom.digitBox.hidden)
 await put('otpauth://hotp/U?secret='+key)
 assert(dom.copy.disabled);assert.match(dom.prompt.textContent,/计数器/);assert(dom.generated.hidden)
 dom.counter.value='1';dom.counter.oninput();await wait()
 assert.equal(dom.code.textContent,'287 082')
 await put(key);assert.equal(dom.type.value,'totp')
 assert.equal(dom.digits.value,'6')
 dom.type.value='battle';dom.type.oninput();await wait()
 assert.equal(dom.code.textContent,'9428 7082')
 dom.restore.onclick();await wait()
 assert.equal(dom.code.textContent,'287 082')
 dom.clear.onclick()
 dom.secret.value='invalid 1';run('parse()');assert.equal(dom.result.dataset.state,'error');assert(dom.prompt.textContent)
 modes[1].onclick();assert.match(dom.prompt.textContent,/二维码图片/);assert(!dom.drop.hidden);assert(dom.field.hidden)
 assert(dom.toggleAdvanced.hidden)
 const importQR=async value=>{context.sample=value;run('defaults();setImageSource(sample);parse()');await wait()}
 await importQR(uri)
 assert(!dom.toggleAdvanced.hidden)
 assert.match(html,/id="drop"[^]*id="imageKeyBox"[^]*id="result"[^]*id="advanced"/)
 assert(dom.advanced.hidden && !dom.imageKeyBox.hidden && !dom.imageKeyLabel.hidden)
 assert.equal(dom.imageKey.value,key)
 const newKey='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
 dom.imageKey.value=newKey;dom.imageKey.oninput();await wait()
 assert(!dom.qr.hidden && dom.advanced.hidden)
 assert.equal(new URL(await checkQR()).searchParams.get('secret'),newKey)
 dom.cancel.onclick()
 dom.imageKey.value=key;dom.imageKey.oninput();await wait()
 assert(dom.qr.hidden)
 checkToggle()
 assert.equal(dom.imageLink.value,uri)
 assert.equal(dom.paramActions.children.at(-1),dom.qr)
 assert.equal(dom.qr.className,'primary')
 assert.equal(dom.imageKey.value,key)
 assert.equal(dom.imageIssuer.value,'Example')
 assert.equal(dom.imageAccount.value,'Alice')
 assert(dom.linkEditor.hidden && !dom.imageLink.hidden)
 assert.equal(dom.imageKey.type,'password')
 for(const target of [dom.imageKey,dom.imageLink,dom.imageAccount,dom.imageIssuer,dom.period]){
  assert(!paste({target,text:'edited',files:[imageFile]}))
  assert(!paste({target,files:[imageFile]}))
 }
 paste({cancelled:true,files:[imageFile]})
 assert.equal(dom.imageLink.value,uri)
 assert(!paste({target:{isContentEditable:true},files:[imageFile]}))
 assert(!paste({files:[{type:'application/pdf'}]}))
 assert(!paste({files:[imageFile],text:key}))
 assert.equal(dom.imageLink.value,uri)
 dom.linkEye.onclick();dom.keyEye.onclick()
 assert(!dom.linkEditor.hidden && dom.imageLink.hidden);assert.equal(dom.imageKey.type,'text')
 assert.equal(dom.linkEditor.value,uri)
 assert.equal(dom.linkLabel.htmlFor,'linkEditor')
 dom.toggleAdvanced.onclick()
 assert.equal(dom.mainActions.children.at(-1),dom.qr)
 assert.equal(dom.linkEditor.value,'')
 assert(dom.linkEditor.hidden && !dom.imageLink.hidden);assert.equal(dom.imageKey.type,'password')
 checkToggle()
 const edit=async (field,value)=>{dom[field].value=value;dom[field].oninput();await wait()}
 dom.linkEye.onclick()
 await edit('linkEditor',uri+'\n'+uri)
 assert(dom.qr.hidden && dom.copy.disabled)
 assert.equal(dom.imageLink.value,'')
 await edit('linkEditor','otpauth://totp/Test%3AJin?secret='+key+'&period=45&digits=7&algorithm=SHA256&issuer=Vendor')
 assert.equal(dom.linkEditor.value,dom.imageLink.value)
 assert.equal(dom.imageIssuer.value,'Vendor')
 assert.equal(dom.imageAccount.value,'Jin')
 assert.equal(dom.hash.value,'SHA256');assert.equal(dom.period.value,'45')
 assert.equal(dom.digits.value,'7')
 for(const [field,param,value] of [['hash','algorithm','SHA512'],['digits','digits','8'],['period','period','100']]){
  await edit(field,value)
  assert.equal(new URL(dom.linkEditor.value).searchParams.get(param),value)
  assert.equal(dom.imageLink.value,dom.linkEditor.value)
 }
 await edit('imageAccount','名字')
 assert.equal(decodeURIComponent(new URL(dom.imageLink.value).pathname),'/Test:名字')
 await edit('imageIssuer','示例')
 assert.equal(decodeURIComponent(new URL(dom.imageLink.value).pathname),'/示例:名字')
 const altKey='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
 await edit('imageKey',altKey)
 const saved=new URL(await checkQR())
 assert.equal(saved.searchParams.get('issuer'),'示例')
 assert.equal(saved.searchParams.get('secret'),altKey)
 assert.equal(saved.searchParams.get('period'),'100')
 assert.equal(saved.searchParams.get('algorithm'),'SHA512')
 assert.equal(saved.searchParams.get('digits'),'8')
 assert.equal(saved.href,dom.imageLink.value)
 assert.equal(dom.linkEditor.value,saved.href)
 dom.linkEye.onclick()
 assert.equal(dom.linkEditor.value,'')
 assert.equal(run('one.value'),await run('generate(parseSecret(document.getElementById("imageLink").value),59)'))
 dom.cancel.onclick()
 await edit('imageKey','not valid!')
 assert(dom.qr.hidden && dom.copy.disabled);assert.equal(dom.imageLink.value,'')
 await edit('imageKey',key)
 assert(!dom.qr.hidden)
 await edit('imageLink','https://example.org')
 assert(dom.qr.hidden && dom.paramFields.hidden && dom.copy.disabled)
 assert.equal(dom.imageKey.value,'')
 dom.restore.onclick();await wait()
 assert.equal(dom.imageAccount.value,'Alice')
 assert.equal(dom.imageKey.value,key)
 assert.equal(dom.imageLink.value,uri)
 assert(dom.qr.hidden);assert.match(dom.summary.textContent,/已解析/)
 assert.equal(dom.digits.value,'8')
 dom.digits.value='6';dom.digits.oninput();await wait()
 assert(!dom.qr.hidden);assert.equal(dom.qr.textContent,'重新生成二维码')
 assert.equal(dom.code.textContent,'287 082')
 const edited=new URL(await checkQR())
 assert.equal(edited.searchParams.get('digits'),'6')
 assert.equal(edited.pathname,'/Example:Alice')
 dom.cancel.onclick()
 dom.digits.value='8';dom.digits.oninput();await wait()
 assert(dom.qr.hidden);assert.match(dom.summary.textContent,/已解析/)
 dom.period.value='60';dom.period.oninput();await wait()
 assert(!dom.qr.hidden)
 dom.restore.onclick();await wait()
 assert(dom.qr.hidden);assert.equal(dom.period.value,'30')
 await importQR('otpauth://hotp/User?secret='+key+'&counter=0')
 assert(dom.qr.hidden)
 dom.linkEye.onclick()
 dom.advance.onclick();await wait()
 assert.equal(new URL(dom.linkEditor.value).searchParams.get('counter'),'1')
 assert(!dom.qr.hidden);assert.equal(new URL(await checkQR()).searchParams.get('counter'),'1')
 dom.cancel.onclick()
 dom.restore.onclick();await wait()
 assert(dom.qr.hidden)
 let decodedType
 context.createImageBitmap=async file=>{decodedType=file.type;throw Error('test corrupt file')}
 assert(paste({files:[{type:'image/gif',size:1024}]}))
 await wait()
 assert.equal(dom.imageLink.value,'');assert.equal(dom.imageKey.value,'');assert(dom.imageLinkBox.hidden && dom.imageKeyBox.hidden && dom.imageKeyLabel.hidden)
 assert.equal(decodedType,'image/gif');assert.match(dom.prompt.textContent,/图片读取失败/)
 decodedType=null
 await run("readImage({type:'image/gif',size:8388609})")
 assert.equal(decodedType,null);assert.match(dom.prompt.textContent,/8 MiB/)
 modes[2].onclick();checkToggle();dom.secret.value=key;run('parse()');dom.add.onclick();await wait();assert.equal(run('accounts.length'),1)
 assert.equal(run('accounts[0].value'),'287082')
 assert(!paste({files:[imageFile]}))
 assert(!paste({target:dom.name,files:[imageFile],text:'Account'}))
 assert.equal(run('mode'),'multi')
 assert.equal(run('accounts.length'),1)
 dom.secret.value=key;run('parse()');dom.add.onclick();assert.equal(run('accounts.length'),1);assert.match(dom.feedback.textContent,/已经/)
 const previous=dom.list.children[0]
 await put('otpauth://hotp/Second?secret='+key+'&counter=0')
 dom.add.onclick();await wait()
 assert.equal(dom.list.children.length,2)
 assert.equal(dom.list.children[1],previous)
 assert.equal(run('accounts[0].value'),'755224')
 assert(dom.advanced.hidden)
 dom.reset.onclick();noDownload();dom.confirm.onclick();assert.equal(run('accounts.length'),0)
 modes[0].onclick();dom.secret.value=key;run('parse()');dom.clear.onclick();await wait();assert(dom.copy.disabled);assert.equal(dom.code.textContent,'');assert(dom.generated.hidden);assert.equal(dom.result.dataset.state,'idle')
 dom.secret.value=key;run('parse()');await wait();now+=300001;run('tick()');assert.equal(dom.secret.value,'')
 console.log('PASS: paste mode isolation, mixed clipboard, script hashes, 6/8-digit RFC, clipboard, rollover, edited QR roundtrip, masked fields, restore, bad input, mode changes, accounts, pending clear, idle expiry')
})().catch(e=>{console.error(e);process.exitCode=1})
