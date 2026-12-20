'use strict';
// The Windows controller provides a fresh one-build key through GitHub Actions secrets.
const fs = require('node:fs');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const [mode,input,output,context] = process.argv.slice(2);
const key = Buffer.from(process.env.BUILD_KEY || '', 'base64');
assert.equal(key.length,32);
const data = fs.readFileSync(input);
const aad = Buffer.from('mac-build-v1/' + context,'utf8');
if (mode === 'seal') {
  const nonce=crypto.randomBytes(12);
  const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(aad);
  const encrypted=cipher.update(data);
  const last=cipher.final();
  fs.writeFileSync(output,Buffer.concat([nonce,cipher.getAuthTag(),encrypted,last]),{flag:'wx'});
} else if (mode === 'open') {
  const cipher=crypto.createDecipheriv('aes-256-gcm',key,data.subarray(0,12));
  cipher.setAAD(aad);
  cipher.setAuthTag(data.subarray(12,28));
  const plain=cipher.update(data.subarray(28));
  const last=cipher.final();
  fs.writeFileSync(output,Buffer.concat([plain,last]),{flag:'wx'});
} else throw Error('unknown command');
