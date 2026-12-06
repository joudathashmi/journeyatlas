"""Build the Sector Journey Atlas with email sign-in on plain PostgreSQL.

The journey data is encrypted with a random data key and kept on the server
(app/lib/atlas_enc.mjs). The key lives in PostgreSQL (table atlas_secret). The server
decrypts the data and sends it only to a signed-in, active user. The key never leaves the server.

  python3 build_pg.py

Outputs: index.pg.html, app/public/index.html, app/vercel.json
The data key is read from .atlas_key (never commit that file).
"""
import json, gzip, os, base64, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API = os.environ.get('ATLAS_API', '/api').rstrip('/')
K = base64.b64decode(open('.atlas_key').read().strip())
assert len(K) == 32

t = open('atlas_template.html', encoding='utf-8').read()
data = json.dumps(json.load(open('data2.json')), ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/')
a = t.index('<script>\nconst D=/*DATA*/'); b = t.rindex('</script>')
code = t[a + len('<script>'):b].replace('/*DATA*/', data, 1)
iv = os.urandom(12)
ct = AESGCM(K).encrypt(iv, gzip.compress(code.encode('utf-8'), 9), None)

BOOT = r'''<script>
/* If the page cannot start (very old browser, Internet Explorer mode, scripts blocked), say so instead of staying blank. */
(function(){ var a=document.getElementById('app'); if(!a) return;
 a.innerHTML='<div id="boot" style="max-width:560px;margin:8vh auto;padding:0 16px;font-size:16px;line-height:1.5"><h1 style="font-size:26px;margin:0 0 8px">Sector Journey Atlas</h1><p id="bootmsg">Loading the sign-in page.</p></div>';
 window.__bootFail=function(m){ var p=document.getElementById('bootmsg'); if(p) p.innerHTML=m };
 window.onerror=function(msg){ window.__bootFail('This page could not start in this browser.<br><br>Open it in a current Chrome, Edge, Firefox or Safari. In Edge, make sure the page is <b>not</b> in Internet Explorer mode.<br><br><small>Detail: '+String(msg).slice(0,160)+'</small>') };
 setTimeout(function(){ if(document.getElementById('boot')) window.__bootFail('The sign-in page is taking too long to start.<br><br>1. Use a current Chrome, Edge, Firefox or Safari (not Internet Explorer mode).<br>2. Open <b>/api/health</b> on this address. If that does not answer, the server program is not running: start it with <b>node server.mjs</b>.') },7000);
})();
</script>
<noscript><p style="max-width:560px;margin:8vh auto;padding:0 16px">Sector Journey Atlas needs JavaScript. Turn it on in the browser and reload.</p></noscript>
<script>
(()=>{ const API=%(api)s, app=document.getElementById('app'), $=s=>document.querySelector(s);
 const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const ok=!!window.fetch;
 try{ sessionStorage.removeItem('atlas-sess') }catch(_){ }
 const save=()=>{};   // the session lives in a cookie that scripts cannot read; nothing is kept in the page
 const HDR={'Content-Type':'application/json','X-Atlas-Request':'1'};
 async function call(method,path,body){
   const r=await fetch(API+'/'+path,{method,headers:HDR,cache:'no-store',credentials:'same-origin',body:body===undefined?undefined:JSON.stringify(body)});
   let j=null; const tx=await r.text(); if(tx){ try{ j=JSON.parse(tx) }catch(_){ j={message:'The service did not answer properly.'} } }
   if(!r.ok){ const e=new Error((j&&j.message)||('Request failed ('+r.status+')')); e.status=r.status; e.code=j&&j.error; throw e } return j }
 // the Users page asks for 'atlas_users?...': map that onto the service
 async function api(method,path,body){ const m=/email=eq\.([^&]+)/.exec(path||''); return call(method,'users'+(m?'?email='+m[1]:''),method==='GET'||method==='DELETE'?undefined:body) }
 async function signOut(){ try{ await call('POST','auth/logout',{}) }catch(_){ } location.hash='#home'; location.reload() }
 async function setPassword(cur,nw){ return call('POST','auth/password',{current:cur,new:nw}) }
 // the journey data comes from the server, and only after sign-in
 async function open(j){ const r=await fetch(API+'/app',{headers:HDR,cache:'no-store',credentials:'same-origin'}); if(!r.ok){ const e=new Error('The atlas could not be loaded.'); e.status=r.status; throw e } const txt=await r.text();
   window.__ATLAS_USER=j.me.username; window.ATLAS_AUTH={me:j.me,api,signOut,setPassword};
   const s=document.createElement('script'); s.textContent=txt; document.body.appendChild(s) }
 const BTN='class="btn" type="submit" style="background:var(--green);border-color:var(--green);color:#fff;font-weight:600;min-height:44px"';
 function gate(note){ document.body.classList.add('locked'); document.title='Sign In | Sector Journey Atlas';
  app.innerHTML='<form id="gate" autocomplete="on" novalidate><h1>Sign In</h1><p>Use your email and your password.</p><label for="gmail">Email<input id="gmail" name="email" type="email" autocomplete="username" required></label><label for="gpw">Password<input id="gpw" name="password" type="password" autocomplete="current-password" required></label><button '+BTN+'>Sign In</button><p class="gmsg" id="gerr" role="alert"></p><p class="gmsg">Access is given by the administrator. If you forgot your password, ask the administrator to reset it.</p></form>';
  const err=m=>{ $('#gerr').textContent=m||'' }; if(note) err(note);
  if(!ok){ err('This browser is too old to open the atlas. Please update it and try again.'); return }
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const em=$('#gmail').value.trim().toLowerCase(), pw=$('#gpw').value, btn=$('#gate button[type=submit]');
   if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)){ err('Enter a full email address, for example name@organisation.sa.'); return }
   if(!pw){ err('Enter your password.'); return }
   btn.disabled=true; btn.textContent='Checking'; err('');
   try{ const j=await call('POST','auth/login',{email:em,password:pw}); if(j.must_change){ first(em,pw); return } await open(j) }
   catch(x){ save(null); btn.disabled=false; btn.textContent='Sign In'; $('#gpw').value='';
     err(x.code==='bad-login'?'The email or the password is not right. Check both and try again.':(x.code==='locked'||x.code==='slow-down'||x.code==='temp-expired')?x.message:x.status?'Sign-in is not working right now. Try again in a moment.':'The sign-in service could not be reached. Check your connection and try again.') } });
  $('#gmail').focus(); }
 // first sign-in with a temporary password: the person must choose their own before the atlas opens
 function first(em,cur){ document.title='Choose Your Password | Sector Journey Atlas';
  app.innerHTML='<form id="gate" autocomplete="on" novalidate><h1>Choose Your Password</h1><p class="gok" role="status">You signed in with a temporary password. Choose your own to continue.</p><input type="text" name="username" autocomplete="username" hidden><label for="gnew">New Password<input id="gnew" name="new-password" type="password" autocomplete="new-password" required></label><label for="gnew2">New Password Again<input id="gnew2" name="new-password-2" type="password" autocomplete="new-password" required></label><button '+BTN+'>Save And Open The Atlas</button><p class="gmsg" id="gerr" role="alert"></p><p class="gmsg">Use at least 10 characters, with a letter and a number.</p><button type="button" class="glink" id="gback">Sign in as someone else</button></form>';
  $('#gate [name=username]').value=em; $('#gback').onclick=()=>{ call('POST','auth/logout',{}).catch(()=>{}); save(null); gate() };
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const nw=$('#gnew').value, btn=$('#gate button[type=submit]'), err=m=>{ $('#gerr').textContent=m||'' };
   if(!nw){ err('Enter a new password.'); return } if(nw!==$('#gnew2').value){ err('The two passwords are not the same.'); return }
   btn.disabled=true; btn.textContent='Saving'; err('');
   try{ await open(await setPassword(cur,nw)) }
   catch(x){ btn.disabled=false; btn.textContent='Save And Open The Atlas'; if(x.status===401){ save(null); gate('Your sign-in has ended. Please sign in again.'); return } err(x.status?(x.message||'The password could not be saved.'):'The sign-in service could not be reached. Try again in a moment.') } });
  $('#gnew').focus(); }
 async function resume(){ try{ await open(await call('GET','session')) }catch(x){ save(null); gate(x.code==='not-listed'?'This email has been blocked. Ask the administrator.':x.status===401?'Your sign-in has ended. Please sign in again.':x.code==='must-change'?'Sign in again to choose your password.':'The sign-in service could not be reached. Try again in a moment.') } }
 // first run: nobody is administrator yet. Whoever holds the portal key creates the owner account here.
 function setupForm(rec){ document.body.classList.add('locked'); document.title='Set Up | Sector Journey Atlas';
  app.innerHTML='<form id="gate" autocomplete="on" novalidate><h1>Set Up The Administrator</h1><p class="gok" role="status">This atlas has no administrator yet. Create the owner account. This screen appears only once.</p><label for="sname">Full Name<input id="sname" name="name" type="text" autocomplete="name" required></label><label for="smail">Email<input id="smail" name="email" type="email" autocomplete="username" required></label><label for="spw">Password<input id="spw" name="new-password" type="password" autocomplete="new-password" required></label><label for="spw2">Password Again<input id="spw2" name="new-password-2" type="password" autocomplete="new-password" required></label><label for="skey">Portal Key<input id="skey" name="portal-key" type="password" autocomplete="off" required></label><button '+BTN+'>Create The Owner Account</button><p class="gmsg" id="gerr" role="alert"></p><p class="gmsg">Password: at least 10 characters, with a letter and a number. The portal key is the long code kept by the person who built this atlas.</p></form>';
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const err=m=>{ $('#gerr').textContent=m||'' }, btn=$('#gate button[type=submit]');
   const nm=$('#sname').value.trim(), em=$('#smail').value.trim().toLowerCase(), pw=$('#spw').value, key=$('#skey').value.trim();
   if(!rec){ if(!nm){ err('Enter your full name.'); return } if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)){ err('Enter a full email address.'); return } }
   if(!pw){ err('Enter a password.'); return } if(pw!==$('#spw2').value){ err('The two passwords are not the same.'); return } if(!key){ err('Paste the portal key.'); return }
   btn.disabled=true; btn.textContent='Setting Up'; err('');
   try{ const j=await call('POST','setup',{email:em,full_name:nm,password:pw,key}); await open(j) }
   catch(x){ btn.disabled=false; btn.textContent='Create The Owner Account'; if(x.code==='done'){ gate('The administrator is already set up. Sign in.'); return } err(x.status?(x.message||'Setup did not work.'):'The service could not be reached. Try again in a moment.') } });
  if(rec){ $('#gate h1').textContent='Set A New Administrator Password'; $('#gate .gok').textContent='The administrator password was cleared. Set a new one with the portal key. Your email and your user list are unchanged.'; for(const id of ['sname','smail']){ const l=$('#'+id).closest('label'); if(l) l.hidden=true } $('#gate button[type=submit]').textContent='Save And Open The Atlas'; $('#spw').focus(); return }
  $('#sname').focus(); }
 let apiDown=0; const down=x=>{ if(!x.status||x.status===404||x.status>=500) apiDown++ };
 (async()=>{ if(!ok){ gate(); return }
  try{ await open(await call('GET','session')); return }catch(x){ down(x); if(x.code==='not-listed'){ gate('This email has been blocked. Ask the administrator.'); return } if(x.code==='must-change'){ gate('Sign in again to choose your password.'); return } }
  try{ const st=await call('GET','setup/status'); if(st&&st.needed){ setupForm(!!st.recovery); return } }catch(x){ down(x) }
  gate(apiDown>=2?'The page loaded, but the sign-in service at /api did not answer. The server program (node server.mjs) must be running and connected to the database. Open /api/health to check.':'') })().catch(e=>{ if(window.__bootFail) window.__bootFail('The page could not start. Detail: '+String(e&&e.message).slice(0,160)) });
})();
</script>''' % dict(api=json.dumps(API))

out = t[:a] + BOOT + t[b + len('</script>'):]
assert '/*DATA*/' not in out and base64.b64encode(K).decode() not in out, 'plaintext leak'
open('index.pg.html', 'w', encoding='utf-8').write(out)
import hashlib
os.makedirs('app/lib', exist_ok=True)
open('app/lib/atlas_enc.mjs', 'w').write('// The journey data and app code, encrypted (AES-256-GCM). Useless without the portal key, which lives only in the database.\nexport const ENC_IV = %s;\nexport const ENC_CT = %s;\n' % (json.dumps(base64.b64encode(iv).decode()), json.dumps(base64.b64encode(ct).decode())))
open('app/lib/keycheck.mjs', 'w').write('// Fingerprint (SHA-256) of the portal key that matches public/index.html. Not the key itself.\nexport const KEY_SHA256 = %s;\n' % json.dumps(hashlib.sha256(base64.b64encode(K)).hexdigest()))

os.makedirs('app/public', exist_ok=True)
open('app/public/index.html', 'w', encoding='utf-8').write(out)
csp = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
H = [('Content-Security-Policy', csp), ('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'), ('Cross-Origin-Opener-Policy', 'same-origin'), ('Cross-Origin-Resource-Policy', 'same-origin'), ('X-Content-Type-Options', 'nosniff'), ('X-Frame-Options', 'DENY'),
     ('Referrer-Policy', 'no-referrer'), ('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')]
json.dump({'rewrites': [{'source': '/api/(.*)', 'destination': '/api/index?__p=$1'}],
           'headers': [{'source': '/(.*)', 'headers': [{'key': k, 'value': v} for k, v in H]}]}, open('app/vercel.json', 'w'), indent=1)
print('html', len(out), 'cipher', len(ct), 'api', API)
