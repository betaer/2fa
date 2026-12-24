'use strict'
const $=id=>document.getElementById(id)
const modes=[...document.querySelectorAll('[data-mode]')]
let copyOwner=null
let mode='text',one=null,accounts=[],revision=0,copyId=0,qrTimer,idle=Date.now(),pending,source=''
const supported=!!globalThis.crypto?.subtle
const {parseSecret,generate,advance}=globalThis.otpTools
const names={totp:'TOTP',hotp:'HOTP',battle:'Battle.net',steam:'Steam'}
const fields=['type','hash','digits','period','counter']
let manual=false, loadedLink=false, originalUri=null, linkIdentity=null
const special=t=>t==='steam'||t==='battle'
function form(c={}){
 $('type').value=c.type??'totp'
 $('hash').value=c.algorithm??'SHA1'
 $('digits').value=String(c.type==='steam'?6:c.digits??6)
 $('period').value=String(c.period??30)
 $('counter').value=String(c.counter??'')
 sync()
}
function sync(){
 const t=$('type').value,hotp=t==='hotp'
 $('counterBox').hidden=!hotp
 $('periodBox').hidden=hotp
 $('digitBox').hidden=t==='steam'
 for(const id of ['hash','digits','period'])$(id).disabled=special(t)
 $('hint').textContent=hotp?'只在点击「下一个码」时递增。刷新后计数不会保存。':
   special(t)?'采用固定参数，仅用于已有的验证器密钥。':
   mode==='image'?'修改仅在本机生效，请与原服务的设置保持一致。':
   '支持 Base32 密钥，也可用 hex: 或 base64: 指定编码。'
}
function defaults(){manual=false;loadedLink=false;form()}
function readForm(){
 const o={type:$('type').value,algorithm:$('hash').value,digits:$('digits').value,
   period:$('period').value,counter:$('counter').value}
 if(o.type==='steam')o.digits=5
 return o
}
function fillImageFields(c){
 $('imageKeyBox').hidden=$('imageKeyLabel').hidden=!c
 $('drop').classList.toggle('loaded',!!c)
 $('imageKey').value=c?new URL(c.uri).searchParams.get('secret'):''
 $('imageAccount').value=c?.username??''
 $('imageIssuer').value=c?.issuer??''
 linkIdentity=c?{issuer:c.issuer,prefix:c.prefix}:null
 $('paramFields').hidden=!!source&&!c
}
function readImageFields(){
 const key=$('imageKey').value.trim()
 if(!/^[A-Z2-7 =-]+$/i.test(key))throw Error('请填写有效的 Base32 密钥。')
 const config=parseSecret(key,{...readForm(),username:$('imageAccount').value,issuer:$('imageIssuer').value})
 // Some imported labels have a prefix distinct from the issuer query parameter.
 if(linkIdentity && config.issuer===linkIdentity.issuer && config.prefix!==linkIdentity.prefix){
  config.prefix=linkIdentity.prefix
  config.uri=otpTools.formatOtpAuth(config)
 }
 return config
}
function showConfig(c){
 const image=mode==='image'
 const changed=image && c.uri!==originalUri
 if(image&&manual)setLinkValue(changed?c.uri:source)
 const origin=image?(changed?'已修改':'已解析'):manual?'手动':c.format==='link'?'按配置':'默认'
 $('qr').hidden=mode==='multi'||c.bytes.length<16||(image&&!changed)
 $('qr').textContent=image?'重新生成二维码':'生成二维码'
 const alg=c.algorithm.replace('GOST3411_2012_','GOST-').replace(/^SHA/,'SHA-')
 $('summary').textContent=[origin,names[c.type],alg,c.type==='steam'?'5 字符':c.digits+' 位',c.period?c.period+' 秒':'手动计数'].join(' · ')
}
function resultState(state,message=''){
 $('result').dataset.state=state
 $('generated').hidden=state!=='ready'
 $('empty').hidden=state==='ready'
 if($('prompt').textContent!==message)$('prompt').textContent=message
}
function error(message){
 if(message&&mode!=='multi'&&!one?.value){
  resultState('error',message)
  $('feedback').textContent=''
 }else $('feedback').textContent=message
}
function clearCopy(){
 copyId++
 copyOwner=null
 $('notice').textContent=$('manual').textContent=''
 $('copy').textContent='复制验证码'
 for(const row of accounts)row.copy.textContent='复制'
}
let qrUrl=null
function closeModal(){
 clearTimeout(qrTimer)
 if($('modal').open)$('modal').close()
 $('downloadQR').hidden=true
 $('downloadQR').removeAttribute('href')
 $('qrImage').removeAttribute('src')
 $('qrImage').hidden=true
 if(qrUrl)URL.revokeObjectURL(qrUrl)
 qrUrl=null
 $('confirm').onclick=null
}
function setLinkValue(value){
 $('imageLink').value=value
 if(!$('linkEditor').hidden)$('linkEditor').value=value
}
function setLinkVisible(visible){
 const input=$('imageLink'),editor=$('linkEditor')
 input.hidden=visible
 editor.hidden=!visible
 editor.value=visible?input.value:''
 $('linkLabel').htmlFor=visible?'linkEditor':'imageLink'
 $('linkEye').textContent=visible?'隐藏':'显示'
 $('linkEye').setAttribute('aria-label',$('linkEye').textContent+'配置链接')
}
function setKeyVisible(visible){
 $('imageKey').type=visible?'text':'password'
 $('keyEye').textContent=visible?'隐藏':'显示'
 $('keyEye').setAttribute('aria-label',$('keyEye').textContent+'密钥')
}
function maskImageFields(){
 setLinkVisible(false)
 setKeyVisible(false)
}
function conceal(){
 maskImageFields()
 $('secret').type='password'
 $('eye').textContent='显示'
 closeModal()
}
function invalidate(){
 revision++
 clearTimeout(pending)
 clearCopy()
 one=null
 closeModal()
 $('code').textContent=''
 $('time').textContent=''
 resultState('idle',mode==='image'?'选择二维码图片后，验证码会显示在这里':'粘贴密钥后，验证码会显示在这里')
 $('progress').value=0
 $('result').classList.remove('near')
 $('copy').disabled=true
 $('summary').textContent=''
 $('advance').hidden=true
 $('progress').hidden=false
 $('qr').hidden=true
 $('add').disabled=true
 error('')
}
function setAdvanced(open){
 if(!open)maskImageFields()
 // Keep one export action and move it after the last editable field.
 const image=mode==='image'
 $(image&&open?'paramActions':'mainActions').append($('qr'))
 $('qr').className=image?'primary':'link'
 $('advanced').hidden=!open
 $('toggleAdvanced').setAttribute('aria-expanded',String(open))
}
$('toggleAdvanced').onclick=()=>setAdvanced($('advanced').hidden)
function setImageSource(value){
 source=value
 originalUri=null
 $('imageLink').value=value
 maskImageFields()
 fillImageFields(null)
 for(const id of ['imageLinkBox','accountBox','issuerBox'])$(id).hidden=!value
 $('toggleAdvanced').hidden=mode==='image'&&!value
 $('choose').textContent=value?'更换二维码图片':'选择二维码图片'
 $('advancedLabel').textContent=value?'编辑参数':'高级参数'
 $('restore').textContent=value?'恢复原始参数':'恢复自动识别'
}
function switchMode(next){
 mode=next
 const multi=next==='multi',image=next==='image'
 invalidate()
 conceal()
 setImageSource('')
 $('secret').value=$('name').value=$('file').value=''
 defaults()
 setAdvanced(false)
 $('field').hidden=image
 $('name').hidden=$('add').hidden=$('list').hidden=!multi
 $('result').hidden=multi
 $('drop').hidden=!image
 $('clear').hidden=$('eye').hidden=true
 modes[2].querySelector('span').textContent=accounts.length?String(accounts.length):'Session'
 $('reset').textContent=multi?'清空全部':'清空'
 $('reset').hidden=!multi||!accounts.length
 for(const btn of modes)btn.setAttribute('aria-pressed',String(btn.dataset.mode===mode))
 for(const id of ['secret','choose','name'])$(id).disabled=!supported
 if(!supported)error('当前环境无法计算，请使用支持 Web Crypto 的 HTTPS 或 localhost 页面。')
 tick()
}
function cycle(row,now=Date.now()){return row.config.type==='hotp'?row.config.counter:Math.floor(now/(row.config.period*1000))}
async function update(row,now){
 const period=row.config.period,step=cycle(row,now)
 const hotp=row.config.type==='hotp'
 const left=hotp?0:Math.ceil(((step+1)*period*1000-now)/1000)
 const soon=!hotp&&left<=Math.min(5,period/5)
 const clock=hotp?'计数 '+step:(soon?'即将刷新 · ':'剩余 ')+left+' 秒'
 if(row.time.textContent!==clock)row.time.textContent=clock
 if(row.next)row.next.disabled=step===18446744073709551615n
 if(row===one){
  $('advance').hidden=!hotp
  $('advance').disabled=step===18446744073709551615n
  $('progress').hidden=hotp
  $('progress').max=period||1
  $('progress').value=left
  $('result').classList.toggle('near',soon)
 }
 if(row.step===step)return
 row.step=step
 const epoch=++row.epoch
 if(row===one)resultState('busy','正在生成验证码…')
 row.code.textContent=row===one?'':'正在生成…'
 row.value=''
 row.copy.disabled=true

 if(copyOwner===row){
  const waiting=row.copy.textContent!=='已复制'&&!$('manual').textContent
  clearCopy()
  if(waiting)$('notice').textContent='验证码已更新，请重新复制。'
 }
 try{
  const value=await generate(row.config,Math.floor(now/1000))
  if(row.epoch!==epoch||!active(row)||document.hidden||cycle(row)!==step)return
  row.value=value
  row.code.textContent=value.length===5?value:value.slice(0,value.length/2)+' '+value.slice(value.length/2)
  if(row===one)resultState('ready')
  row.copy.disabled=false
 }catch{
  if(active(row)&&row.epoch===epoch){
   if(row===one)error('无法计算验证码，请检查当前浏览器。')
   else row.code.textContent='无法计算'
  }
 }
}
const active=row=>row&&(row===one||(mode==='multi'&&accounts.includes(row)))
function tick(){
 const now=Date.now()
 if(now-idle>=300000){wipe();return}
 if(document.hidden)return
 if(mode==='multi')for(const row of accounts)update(row,now)
 else if(one)update(one,now)
}
function parse(){
 invalidate()
 const image=mode==='image'
 const input=image?($('linkEditor').hidden?$('imageLink'):$('linkEditor')).value.trim():$('secret').value.trim()
 if(mode!=='image')$('clear').hidden=$('eye').hidden=!$('secret').value
 if(!image&&!input)return
 if(image&&!source)return
 try{
  if(image&&!manual&&!/^(?:otpauth|steam|battle(?:\.net|net)?):\/\//i.test(input))
   throw Error('请填写完整的验证器配置链接。')
  const config=image&&manual?readImageFields():parseSecret(input,manual?readForm():{})
  if(!manual){
   form(config)
   if(image){
    fillImageFields(config)
    if(input===source.trim())originalUri=config.uri
   }
  }
  showConfig(config)
  if(config.bytes.length<16)$('feedback').textContent='密钥较短，仅支持取码。建议在原服务重新绑定。'
  one={config,code:$('code'),time:$('time'),copy:$('copy'),epoch:0}
  if(mode==='multi'){$('add').disabled=false;return}
  tick()
 }catch(e){
  if(image){
   if(manual)setLinkValue('')
   else fillImageFields(null)
  }
  if(!manual&&/^otpauth:\/\/hotp\//i.test(input)&&e.message.includes('计数器')){
   try{
    const partial=parseSecret(input,{counter:'0'})
    form(partial)
    $('counter').value=''
    if(image)fillImageFields(partial)
   }catch{}
  }
  error(e.message)
 }
}
function nextCode(row){
 if(!active(row)||row.config.type!=='hotp')return
 try{
  const next=advance(row.config)
  if(row===one){
   closeModal();manual=true;form(next)
   showConfig(next)
  }
  clearCopy();row.config=next;tick()
 }catch(e){error(e.message)}
}
async function copyCode(row){
 if(!active(row)||!row.value)return
 clearCopy()
 const id=copyId,step=row.step
 if(cycle(row)!==step){tick();$('notice').textContent='验证码已更新，请重新复制。';return}
 copyOwner=row
 let ok=false
 try{await navigator.clipboard.writeText(row.value);ok=true}catch{}
 if(id!==copyId||!active(row)||document.hidden)return
 if(cycle(row)!==step||step!==row.step){$('notice').textContent='验证码已过期，请重新复制。';return}
 if(ok){
  row.copy.textContent='已复制'
  setTimeout(()=>{if(id===copyId)clearCopy()},1500)
 }else{
  $('notice').textContent='浏览器未允许复制，请手动选择下方数字。'
  $('manual').textContent=row.value
 }
}
function addRow(){
 if(!one||mode!=='multi')return
 if(accounts.length>=20)return error('最多同时保留 20 个临时账号。')
 const config=one.config
 const fingerprint=c=>new URL(c.uri).searchParams.get('secret')+'|'+c.type+'|'+c.algorithm+'|'+c.period+'|'+c.digits
 if(accounts.some(r=>fingerprint(r.config)===fingerprint(config)))return error('这个配置已经添加。')
 let label=$('name').value.trim()||[config.issuer,config.username?config.username.slice(0,1)+'••':''].filter(Boolean).join(' · ')
 if(!label){let i=1;while(accounts.some(r=>r.label==='账号 '+i))i++;label='账号 '+i}
 if(accounts.some(r=>r.label===label))return error('请使用不同的账号备注。')
 const make=(tag,text='')=>{const el=document.createElement(tag);el.textContent=text;return el}
 const node=make('div'),info=make('div'),tools=make('div'),code=make('strong'),time=make('small'),copy=make('button','复制'),remove=make('button','移除')
 const row={label,code,time,copy,config,epoch:0}
 node.className='account'
 tools.className='tools'
 copy.className='link'
 copy.disabled=true
 copy.onclick=()=>copyCode(row)
 remove.onclick=()=>{accounts=accounts.filter(x=>x!==row);node.remove();modes[2].querySelector('span').textContent=accounts.length?String(accounts.length):'Session';clearCopy();$('reset').hidden=!accounts.length}
 info.append(make('small',label+' · '+names[config.type]),code,time)
 if(config.type==='hotp'){
  row.next=make('button','下一个码')
  row.next.onclick=()=>nextCode(row)
  tools.append(row.next)
 }
 tools.append(copy,remove)
 node.append(info,tools)
 $('list').prepend(node)
 accounts.unshift(row)
 switchMode('multi')
}
function qrPng(qr){
 const cell=8,margin=cell*6
 const canvas=document.createElement('canvas')
 canvas.width=canvas.height=qr.getModuleCount()*cell+2*margin
 const ctx=canvas.getContext('2d')
 ctx.fillStyle='white'
 ctx.fillRect(0,0,canvas.width,canvas.height)
 ctx.translate(margin,margin)
 qr.renderTo2dContext(ctx,cell)
 return new Promise(resolve=>canvas.toBlob(resolve,'image/png'))
}
function ask(clear){
 const row=one
 if(!clear&&!row)return
 $('question').textContent=clear?'清空全部临时账号？':mode==='image'?'按修改后的参数生成二维码？':'显示绑定二维码？'
 $('warning').textContent=clear?'将移除当前会话中的 '+accounts.length+' 条配置。':(mode==='image'?'修改仅在本机生效，不会更改原服务的验证设置。':'')+'二维码包含完整密钥，请仅用自己的设备扫描。'
 $('cancel').textContent='取消'
 $('confirm').hidden=false
 $('confirm').textContent=clear?'确认清空':'确认显示'
 $('confirm').disabled=false
 const confirm=async()=>{
  if(clear){accounts=[];$('list').replaceChildren();switchMode('multi');return}
  if(row!==one)return closeModal()
  try{
   const qr=qrcode(0,'M')
   qr.addData(row.config.uri);qr.make()
   $('confirm').disabled=true
   const png=await qrPng(qr)
   if($('confirm').onclick!==confirm||row!==one||document.hidden)return
   if(!png)throw Error('PNG')
   qrUrl=URL.createObjectURL(png)
   $('qrImage').src=qrUrl
   $('qrImage').hidden=false
   $('downloadQR').href=qrUrl
   $('downloadQR').hidden=false
   $('question').textContent='绑定二维码'
   const extension=special(row.config.type)||row.config.digits===7||row.config.algorithm.startsWith('GOST')
   $('warning').textContent=(extension?'部分验证器不支持此格式，请核对导入结果。':'')+'二维码将在 30 秒后收起。图片含完整密钥，请妥善保管。'
   $('confirm').hidden=true;$('cancel').textContent='收起'
   qrTimer=setTimeout(closeModal,30000)
  }catch{closeModal();error('配置过长或无法生成二维码。')}
 }
 $('confirm').onclick=confirm
 $('modal').showModal()
}
const imageType=/^image\/(png|jpeg|webp|gif)$/
async function readImage(file){
 if(!file||mode!=='image'||!supported)return
 invalidate()
 const id=revision
 defaults()
 setAdvanced(false)
 setImageSource('')
 $('reset').hidden=false
 if(!imageType.test(file.type)||file.size>8388608)return error('请选择不超过 8 MiB 的 PNG、JPEG、WebP 或 GIF 图片。')
 resultState('busy','正在识别二维码…')
 let bitmap
 try{
  bitmap=await createImageBitmap(file)
  if(id!==revision||document.hidden)return
  if(bitmap.width*bitmap.height>16000000)return error('图片过大，请先裁剪到二维码区域。')
  const canvas=document.createElement('canvas')
  const ratio=Math.min(1,2000/Math.max(bitmap.width,bitmap.height))
  canvas.width=Math.max(1,Math.round(bitmap.width*ratio));canvas.height=Math.max(1,Math.round(bitmap.height*ratio))
  const ctx=canvas.getContext('2d',{willReadFrequently:true})
  ctx.drawImage(bitmap,0,0,canvas.width,canvas.height)
  const scan=()=>jsQR(ctx.getImageData(0,0,canvas.width,canvas.height).data,canvas.width,canvas.height)
  const found=scan()
  if(!found||!/^(?:otpauth|steam|battle(?:\.net|net)?):\/\//i.test(found.data))return error('请提供单个验证器配置二维码。')
  const loc=found.location
  ctx.beginPath()
  for(const p of [loc.topLeftCorner,loc.topRightCorner,loc.bottomRightCorner,loc.bottomLeftCorner])ctx.lineTo(p.x,p.y)
  ctx.closePath();ctx.fillStyle='#fff';ctx.fill()
  if(scan())return error('请只保留一个二维码。')
  setImageSource(found.data);loadedLink=true
  parse()
 }catch{if(revision===id)error('图片读取失败，请换一张清晰的图片。')}
 finally{bitmap?.close?.()}
}
function wipe(){
 accounts=[];$('list').replaceChildren();idle=Date.now();switchMode('text')
}
for(const btn of modes)btn.onclick=()=>{if(mode!==btn.dataset.mode)switchMode(btn.dataset.mode)}
$('secret').oninput=()=>{
 invalidate()
 const value=$('secret').value.trim()
 const structured=/^[a-z.]+:\/\//i.test(value)
 if(structured||loadedLink||!value)defaults()
 loadedLink=structured
 $('eye').hidden=$('clear').hidden=!$('secret').value
 pending=setTimeout(parse,180)
}
$('secret').onkeydown=e=>{if(e.key==='Enter'){parse();if(mode==='multi'&&one)addRow()}}
$('secret').onpaste=e=>{
 const text=e.clipboardData?.getData('text/plain')?.trim()
 if(text&&$('secret').value&&$('secret').selectionStart===0&&$('secret').selectionEnd===$('secret').value.length)defaults()
 if(text&&(/[\r\n]/.test(text)||text.length>2048)){
  e.preventDefault();switchMode(mode);error('请每次粘贴一条配置，最多 2048 个字符。')
 }
}
$('eye').onclick=()=>{const hide=$('secret').type==='text';$('secret').type=hide?'password':'text';$('eye').textContent=hide?'显示':'隐藏'}
$('clear').onclick=()=>{switchMode(mode);$('secret').focus()}
$('reset').onclick=()=>mode==='multi'?ask(true):switchMode(mode)
$('copy').onclick=()=>copyCode(one)
$('qr').onclick=()=>ask(false)
$('cancel').onclick=closeModal
$('modal').oncancel=closeModal
$('add').onclick=addRow
$('advance').onclick=()=>nextCode(one)
$('restore').onclick=()=>{
 if(mode==='image')setImageSource(source)
 defaults();parse()
}
$('linkEye').onclick=()=>setLinkVisible($('linkEditor').hidden)
$('keyEye').onclick=()=>setKeyVisible($('imageKey').type==='password')
$('imageLink').oninput=()=>{manual=false;parse()}
$('linkEditor').oninput=()=>{
 const value=$('linkEditor').value.trim()
 // Never concatenate pasted lines when returning to the masked input.
 $('imageLink').value=/[\r\n]/.test(value)?'':value
 manual=false
 parse()
}
for(const id of [...fields,'imageKey','imageAccount','imageIssuer'])$(id).oninput=()=>{
 manual=true
 if(id==='type'){
  const type=$('type').value
  if(special(type)){
   $('hash').value='SHA1';$('digits').value=type==='battle'?'8':'6';$('period').value='30'
  }
  sync()
 }
 parse()
}
$('choose').onclick=()=>$('file').click()
$('file').onchange=()=>{readImage($('file').files[0]);$('file').value=''}
document.addEventListener('paste',e=>{
 // Keep native paste in every input, including the decoded QR editor.
 const target=e.target
 if(e.defaultPrevented||$('modal').open||!supported||mode==='multi'||
    target.isContentEditable||['INPUT','TEXTAREA','SELECT'].includes(target.tagName))return
 const data=e.clipboardData
 if(!data)return
 const text=data.getData('text/plain').trim()
 if(mode==='text'){
  // Page-level paste only accepts a recognized config into an empty field.
  if(!text||$('secret').value)return
  try{parseSecret(text)}catch{return}
  e.preventDefault()
  $('secret').value=text
  $('secret').oninput()
  $('secret').focus()
  return
 }
 const file=data.files?.[0]
 if(mode!=='image'||text||!file||!imageType.test(file.type))return
 e.preventDefault()
 readImage(file)
})
document.addEventListener('dragover',e=>e.preventDefault())
document.addEventListener('drop',e=>{
 e.preventDefault()
 const file=e.dataTransfer.files[0]
 if(file&&mode!=='multi'){
  if(mode!=='image')switchMode('image')
  readImage(file)
 }
})
document.addEventListener('visibilitychange',()=>{
 if(!document.hidden){
  if(!one&&mode==='image'&&$('result').dataset.state==='busy')invalidate()
  tick();return
 }
 conceal();clearCopy();revision++;setAdvanced(false)
 for(const row of [...accounts,one].filter(Boolean)){
  row.epoch++;row.step=null;row.value='';row.code.textContent='';row.copy.disabled=true
  if(row===one)resultState('hidden','验证码已隐藏')
 }
})
for(const type of ['pointerdown','input','keydown','paste','drop'])document.addEventListener(type,()=>{if(Date.now()-idle>=300000)wipe();idle=Date.now()},true)
window.addEventListener('pagehide',wipe)
window.addEventListener('pageshow',e=>{if(e.persisted)wipe()})
switchMode('text')
setInterval(tick,250)
