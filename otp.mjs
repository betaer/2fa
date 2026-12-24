// Local ESM adapter, usable in modern browsers and Node.js.
import './vendor/gost.js'
import * as core from './totp.js'
const api=core.default ?? globalThis.otpTools
export const {parseSecret,generate,advance,formatOtpAuth}=api
export const parseTotpInput=parseSecret
export async function getTotp(config,nowMs=Date.now()){
  if(config.type==='hotp')throw new TypeError('Use generate(config) for HOTP')
  if(!Number.isSafeInteger(nowMs)||nowMs<0)throw new RangeError('Invalid timestamp')
  const duration=config.period*1000
  const validFromMs=Math.floor(nowMs/duration)*duration
  return {code:await generate(config,Math.floor(nowMs/1000)),validFromMs,validUntilMs:validFromMs+duration}
}
