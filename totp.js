// OTP inputs stay in the caller's memory. No network or storage dependencies.
;(() => {
'use strict'
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const STEAM = '23456789BCDFGHJKMNPQRTVWXY'
const MAX = (1n << 64n) - 1n
const fields = ['secret','issuer','digits','period','counter','algorithm','encoder','type']
const fail = message => { throw new Error(message) }
const bad = () => fail('请检查密钥格式。默认使用 Base32，也支持 hex: 或 base64: 前缀。')
function encode(bytes) {
  let bits=0, n=0, s=''
  for (const byte of bytes) {
    n=n<<8|byte
    bits+=8
    while (bits>=5) { bits-=5; s+=BASE32[(n>>>bits)&31] }
  }
  if (bits) s+=BASE32[(n<<(5-bits))&31]
  return s
}
function decode(s, explicit) {
  let bytes
  if (explicit && /^hex:/i.test(s)) {
    const hex=s.slice(4).replace(/ /g,'')
    if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) bad()
    bytes=Uint8Array.from(hex.match(/../g), x=>parseInt(x,16))
  } else if (explicit && /^base64:/i.test(s)) {
    const b=s.slice(7)
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b)) bad()
    try {
      const decoded=atob(b)
      if (btoa(decoded).replace(/=+$/,'')!==b.replace(/=+$/,'')) bad()
      bytes=Uint8Array.from(decoded, c=>c.charCodeAt(0))
    } catch { bad() }
  } else {
    const raw=s.replace(/[ -]/g,'')
    if (!/^[a-z2-7]+=*$/i.test(raw)) bad()
    const secret=raw.toUpperCase().replace(/=+$/,'')
    if (raw.includes('=') && raw.length!==Math.ceil(secret.length/8)*8) bad()
    const out=[]
    let bits=0,n=0
    for(const c of secret){
      n=n<<5|BASE32.indexOf(c)
      bits+=5
      if(bits>=8){bits-=8;out.push(n>>>bits&255)}
    }
    bytes=Uint8Array.from(out)
    if(encode(bytes)!==secret) bad()
  }
  if(bytes.length<10) fail('密钥太短，请检查是否复制完整。')
  return bytes
}
function algorithm(raw) {
  const s=String(raw).toUpperCase().replace(/[._ -]/g,'')
  if(/^SHA(1|256|512)$/.test(s)) return s
  const gost=/^(?:GOSTR?3411(?:2012)?|STREEBOG)(256|512)$/.exec(s)
  if(gost) return 'GOST3411_2012_'+gost[1]
  fail('不支持该算法，请核对原始配置。')
}
function kind(value) {
  const t=String(value).toLowerCase()
  if(['battle','battle.net','battlenet'].includes(t))return 'battle'
  if(['totp','hotp','steam'].includes(t))return t
  fail('暂不支持这种验证码类型。')
}
function label(value) {
  if(typeof value!=='string'||/[\x00-\x1f\x7f:\u202a-\u202e\u2066-\u2069]/.test(value)||value.length>256)
    fail('请检查服务商和用户名，不能包含冒号或控制字符。')
  return value.trim()
}
function unpack(text) {
  const s=text.trim()
  if(!s||s.length>2048||/[\r\n\t]/.test(s))fail('请输入单条完整配置，最多 2048 个字符。')
  const short=/^(steam|battle(?:\.net|net)?):\/\/([^/?#]+)\/?$/i.exec(s)
  if(short)return {bytes:decode(short[2],false),type:kind(short[1]),format:'link'}
  if(!/^otpauth:/i.test(s)){
    if(/:\/\//.test(s))fail('请使用单个 OTP 配置，普通网址和批量迁移包无法直接使用。')
    return {bytes:decode(s,true),type:'totp',format:'key'}
  }
  const match=/^otpauth:\/\/([a-z.]+)\/([^?#]*)\?([^#]+)$/i.exec(s)
  if(!match)fail('配置链接不完整，请检查格式。')
  let path, params=Object.create(null)
  try{
    path=decodeURIComponent(match[2])
    decodeURIComponent(match[3])
  }catch{fail('配置链接编码有误。')}
  for(const [k,v] of new URLSearchParams(match[3])){
    const name=k.toLowerCase()
    if(!fields.includes(name))continue
    if(name in params)fail('配置含有重复参数，请核对原始链接。')
    params[name]=v
  }
  if(!params.secret)fail('配置缺少 secret 密钥。')
  let type=kind(match[1])
  const markers=[params.encoder,params.type].filter(x=>x!==undefined).map(kind)
  if(new Set(markers).size>1)fail('配置中的类型标记冲突。')
  if(markers.length&&markers[0]!==type){
    if(type!=='totp'||!['steam','battle'].includes(markers[0]))fail('验证码类型与链接冲突。')
    type=markers[0]
  }
  const split=path.indexOf(':')
  const prefix=split<0?'':label(path.slice(0,split))
  const username=label(path.slice(split+1))
  if(type!=='hotp' && params.counter!==undefined)fail('时间型配置不应带有计数器。')
  if(type==='hotp' && params.period!==undefined)fail('计数型配置不应带有周期。')
  return {...params,bytes:decode(params.secret,false),format:'link',type,prefix,username,issuer:label(params.issuer??prefix)}
}
function parseSecret(input,options={}){
  const data=unpack(input)
  const type=kind(options.type??data.type)
  const fixed=type==='battle'||type==='steam'
  const digits=String(options.digits??data.digits??(fixed?(type==='steam'?5:8):6))
  const algo=algorithm(options.algorithm??data.algorithm??'SHA1')
  const period=String(options.period??data.period??30)
  if(fixed && (digits!==(type==='steam'?'5':'8')||algo!=='SHA1'||period!=='30'))
    fail('专用类型与算法、位数或周期冲突，请核对原始配置。')
  if(!fixed&&!/^[678]$/.test(digits))fail('验证码位数须为 6、7 或 8。')
  if(type!=='hotp'&&!/^[1-9]\d{0,2}$/.test(period))fail('周期须为 1 至 999 的整数。')
  if(type==='hotp'&&typeof options.counter==='number'&&!Number.isSafeInteger(options.counter))
    fail('大计数器请用十进制字符串或 BigInt。')
  const counter=String(options.counter??data.counter??'')
  if(type==='hotp'&&(!/^\d{1,20}$/.test(counter)||BigInt(counter)>MAX))
    fail('请在高级参数中填写原服务的计数器（0 至 18446744073709551615）。')
  const issuer=label(options.issuer??data.issuer??'')
  const username=label(options.username??data.username??'')
  const prefix=issuer===data.issuer?(data.prefix||issuer):issuer
  const c={type,algorithm:algo,digits:Number(digits),period:type==='hotp'?null:Number(period),
    counter:type==='hotp'?BigInt(counter):null,issuer,prefix,username,bytes:data.bytes,format:data.format}
  c.uri=formatOtpAuth(c)
  return c
}
function formatOtpAuth(c){
  const p=new URLSearchParams({secret:encode(c.bytes)})
  if(c.issuer)p.set('issuer',c.issuer)
  p.set('algorithm',c.algorithm)
  p.set('digits',String(c.digits))
  if(c.type==='hotp')p.set('counter',String(c.counter))
  else p.set('period',String(c.period))
  const path=(c.prefix?encodeURIComponent(c.prefix)+':':'')+encodeURIComponent(c.username||'betaer.github.io')
  return 'otpauth://'+c.type+'/'+path+'?'+p.toString().replace(/\+/g,'%20')
}
function advance(c){
  if(c.type!=='hotp'||c.counter>=MAX)fail('计数器无法继续增加。')
  const next={...c,counter:c.counter+1n}
  next.uri=formatOtpAuth(next)
  return next
}
async function generate(c,seconds=Math.floor(Date.now()/1000)){
  const buffer=new Uint8Array(8)
  const word=c.type==='hotp'?c.counter:BigInt(Math.floor(seconds/c.period))
  if(word<0n||word>MAX)fail('时间或计数器超出范围。')
  new DataView(buffer.buffer).setBigUint64(0,word)
  let mac
  if(c.algorithm.startsWith('GOST')){
    const hmac=globalThis.otpGost?.['Streebog'+c.algorithm.slice(-3)+'HMAC']
    if(!hmac)fail('GOST 组件未加载。')
    mac=hmac(c.bytes).update(buffer).digest()
  }else{
    const key=await crypto.subtle.importKey('raw',c.bytes,{name:'HMAC',hash:c.algorithm.replace('SHA','SHA-')},false,['sign'])
    mac=new Uint8Array(await crypto.subtle.sign('HMAC',key,buffer))
  }
  let value=new DataView(mac.buffer,mac.byteOffset,mac.byteLength).getUint32(mac[mac.length-1]&15)&0x7fffffff
  if(c.type==='steam'){
    let code=''
    for(let i=0;i<5;i++){code+=STEAM[value%STEAM.length];value=Math.floor(value/STEAM.length)}
    return code
  }
  return String(value).slice(-c.digits).padStart(c.digits,'0')
}
const api=Object.freeze({parseSecret,generate,advance,formatOtpAuth})
if(typeof module!=='undefined'&&module.exports)module.exports=api
else globalThis.otpTools=api
})()
