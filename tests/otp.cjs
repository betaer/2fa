const test=require('node:test'),assert=require('node:assert/strict')
require('../vendor/gost.js')
const {parseSecret:read,generate,advance}=require('../totp.js')
const key='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
const link='otpauth://totp/Demo:Alice?secret='+key
test('RFC 6238 appendix B: 18 vectors including leading zero and post-2038',async()=>{
 const rows=[
  [59,'94287082','46119246','90693936'],
  [1111111109,'07081804','68084774','25091201'],
  [1111111111,'14050471','67062674','99943326'],
  [1234567890,'89005924','91819424','93441116'],
  [2000000000,'69279037','90698825','38618901'],
  [20000000000,'65353130','77737706','47863826']]
 for(const [i,algorithm] of ['SHA1','SHA256','SHA512'].entries()){
  const bytes=Buffer.from('1234567890'.repeat(7).slice(0,[20,32,64][i]))
  const c=read('hex:'+bytes.toString('hex'),{algorithm,digits:8})
  for(const row of rows) assert.equal(await generate(c,row[0]),row[i+1])
 }
})
test('RFC 4226 appendix D: 10 counters, time has no effect',async()=>{
 let c=read('otpauth://hotp/A?secret='+key+'&counter=0')
 for(const expected of ['755224','287082','359152','969429','338314','254676','287922','162583','399871','520489']){
  assert.equal(await generate(c,59),expected)
  assert.equal(await generate(c,0),expected)
  c=advance(c)
  assert.equal(read(c.uri).counter,c.counter)
 }
 assert.throws(()=>advance(read(key,{type:'hotp',counter:'18446744073709551615'})))
})
test('RFC 7836 appendix B HMAC 256 & 512',async()=>{
 const k=Uint8Array.from({length:32},(_,i)=>i)
 const msg=Uint8Array.from(Buffer.from('0126bdb87800af214341456563780100','hex'))
 for(const [n,hex] of [[256,'a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9'],
 [512,'a59bab22ecae19c65fbde6e5f4e9f5d8549d31f037f9df9b905500e171923a773d5f1530f2ed7e964cb2eedc29e9ad2f3afe93b2814f79f5000ffc0366c251e6']]){
  const mac=otpGost['Streebog'+n+'HMAC'](k).update(msg).digest()
  assert.equal(Buffer.from(mac).toString('hex'),hex)
  const c=read(link+'&algorithm=GOST3411_2012_'+n+'&digits=7')
  assert.equal((await generate(c,59)).length,7)
  assert.equal(await generate(c,59),await generate(read(c.uri),59))
 }
})
test('type markers, alternate encodings and 7 digits',async()=>{
 assert.equal(await generate(read('steam://'+key),59),'PV9M4')
 assert.equal(await generate(read(link+'&encoder=steam'),59),'PV9M4')
 assert.equal(await generate(read('otpauth://battle/A?secret='+key),59),'94287082')
 assert.equal(await generate(read(link+'&digits=7'),59),'4287082')
 assert.equal(await generate(read(link+'&digits=7&period=60'),60),'4287082')
 assert.equal(await generate(read('base64:'+Buffer.from('12345678901234567890').toString('base64')),59),'287082')
 assert.equal(read(link+'&issuer=Steam').type,'totp')
 assert.equal(read(link+'&algorithm=SHA-256').algorithm,'SHA256')
})
test('QR export fills only a missing account label and leaves issuer and codes intact',async()=>{
 const c=read(key)
 assert.equal(c.uri,'otpauth://totp/betaer.github.io?secret='+key+'&algorithm=SHA1&digits=6&period=30')
 assert.equal(await generate(read(c.uri),59),await generate(c,59))
 const next=advance(read(key,{type:'hotp',counter:0}))
 assert.equal(new URL(next.uri).pathname,'/betaer.github.io')
 assert.equal(read(next.uri).counter,1n)
 assert.equal(read(read('otpauth://totp/Alice?secret='+key).uri).username,'Alice')
 const imported=read(read('otpauth://totp/?secret='+key+'&issuer=Example').uri)
 assert.equal(imported.issuer,'Example')
 assert.equal(imported.username,'betaer.github.io')
})
test('identity survives URI roundtrip, large counter is exact',()=>{
 const c=read('otpauth://hotp/例子%3A用户?secret='+key+'&counter=9007199254740993&issuer=Demo%20App')
 assert.equal(c.username,'用户');assert.equal(c.prefix,'例子')
 assert.equal(read(c.uri).issuer,'Demo App')
 assert.equal(read(advance(c).uri).counter,9007199254740994n)
})
test('invalid, unsupported, conflicting and ambiguous inputs fail closed',()=>{
 for(const tail of ['&digits=5','&period=0','&period=1000','&algorithm=md5','&counter=0','&secret='+key,'&encoder=bad','&issuer=a&ISSUER=b','&type=steam&digits=8','&type=battle&algorithm=SHA256'])assert.throws(()=>read(link+tail))
 for(const raw of [key+'\n'+key,link.replace('totp','hotp'),link.replace('totp','hotp')+'&counter=18446744073709551616','https://example.org','otpauth-migration://offline?data=abc','AB01'])assert.throws(()=>read(raw))
})
test('ES module exposes millisecond window boundaries',async()=>{
 const {parseTotpInput,getTotp}=await import('../otp.mjs')
 assert.deepEqual(await getTotp(parseTotpInput(key),59999),{code:'287082',validFromMs:30000,validUntilMs:60000})
})
