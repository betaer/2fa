// Run from the repository root. No dependencies or HTTP requests.
import { readFileSync as read,writeFileSync as write } from 'node:fs'
import { createHash } from 'node:crypto'
const file=name=>read(name,'utf8').replace(/\r\n/g,'\n')
const hash=text=>"'sha256-"+createHash('sha256').update(text).digest('base64')+"'"
const hashes=[]
const css=file('style.css')
let page=file('index.html').replace('<link rel="stylesheet" href="style.css">','<style>'+css+'</style>')
page=page.replace(/<script src="([^"]+)"><\/script>/g,(_,name)=>{
 const code=file(name)
 if(/<\/script/i.test(code))throw Error('Unsafe inline source')
 hashes.push(hash(code))
 return '<script>'+code+'</script>'
})
const notices=['vendor/qr.LICENSE','vendor/jsQR.LICENSE','vendor/gost.LICENSE'].map(file).join('\n')
page=page.replace("script-src 'self'",'script-src '+hashes.join(' ')).replace("style-src 'self'",'style-src '+hash(css))
page=page.replace('</body>',()=>'<template id="licenses">'+notices.replaceAll('&','&amp;').replaceAll('<','&lt;')+'</template>\n</body>')
write('docs/review.html',page)
