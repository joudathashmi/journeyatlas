"""Build the Sector Journey Atlas with email sign-in on plain PostgreSQL.

The journey data stays inside the page, encrypted with a random data key.
The key lives in PostgreSQL (table atlas_secret). The small server in app/
releases it only to a signed-in, active email on the access list (table atlas_users).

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

BOOT = r'''<script id="enc" type="application/octet-stream">%(ct)s</script>
<script>
(()=>{ const API=%(api)s, IV='%(iv)s', app=document.getElementById('app'), $=s=>document.querySelector(s);
 const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const ok=!!(window.crypto&&crypto.subtle&&window.DecompressionStream&&window.fetch);
 const SK='atlas-sess'; let TOK=null;
 const load=()=>{ try{ return sessionStorage.getItem(SK)||null }catch(_){ return null } };
 const save=s=>{ TOK=s; try{ s?sessionStorage.setItem(SK,s):sessionStorage.removeItem(SK) }catch(_){ } };
 async function call(method,path,body){ const h={'Content-Type':'application/json'}; if(TOK) h.Authorization='Bearer '+TOK;
   const r=await fetch(API+'/'+path,{method,headers:h,cache:'no-store',body:body===undefined?undefined:JSON.stringify(body)});
   let j=null; const tx=await r.text(); if(tx){ try{ j=JSON.parse(tx) }catch(_){ j={message:'The service did not answer properly.'} } }
   if(!r.ok){ const e=new Error((j&&j.message)||('Request failed ('+r.status+')')); e.status=r.status; e.code=j&&j.error; throw e } return j }
 // the Users page asks for 'atlas_users?...': map that onto the service
 async function api(method,path,body){ const m=/email=eq\.([^&]+)/.exec(path||''); return call(method,'users'+(m?'?email='+m[1]:''),method==='GET'||method==='DELETE'?undefined:body) }
 async function signOut(){ try{ if(TOK) await call('POST','auth/logout',{}) }catch(_){ } save(null); location.hash='#home'; location.reload() }
 async function setPassword(cur,nw){ return call('POST','auth/password',{current:cur,new:nw}) }
 async function open(j){ const key=await crypto.subtle.importKey('raw',b64(j.k),{name:'AES-GCM'},false,['decrypt']);
   const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64(IV)},key,b64(document.getElementById('enc').textContent));
   const txt=await new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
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
   try{ const j=await call('POST','auth/login',{email:em,password:pw}); save(j.token); if(j.must_change){ first(em,pw); return } await open(j) }
   catch(x){ save(null); btn.disabled=false; btn.textContent='Sign In'; $('#gpw').value='';
     err(x.code==='bad-login'?'The email or the password is not right. Check both and try again.':x.code==='locked'?x.message:x.status?'Sign-in is not working right now. Try again in a moment.':'The sign-in service could not be reached. Check your connection and try again.') } });
  $('#gmail').focus(); }
 // first sign-in with a temporary password: the person must choose their own before the atlas opens
 function first(em,cur){ document.title='Choose Your Password | Sector Journey Atlas';
  app.innerHTML='<form id="gate" autocomplete="on" novalidate><h1>Choose Your Password</h1><p class="gok" role="status">You signed in with a temporary password. Choose your own to continue.</p><input type="text" name="username" autocomplete="username" hidden><label for="gnew">New Password<input id="gnew" name="new-password" type="password" autocomplete="new-password" required></label><label for="gnew2">New Password Again<input id="gnew2" name="new-password-2" type="password" autocomplete="new-password" required></label><button '+BTN+'>Save And Open The Atlas</button><p class="gmsg" id="gerr" role="alert"></p><p class="gmsg">Use at least 8 characters, with a letter and a number.</p><button type="button" class="glink" id="gback">Sign in as someone else</button></form>';
  $('#gate [name=username]').value=em; $('#gback').onclick=()=>{ call('POST','auth/logout',{}).catch(()=>{}); save(null); gate() };
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const nw=$('#gnew').value, btn=$('#gate button[type=submit]'), err=m=>{ $('#gerr').textContent=m||'' };
   if(!nw){ err('Enter a new password.'); return } if(nw!==$('#gnew2').value){ err('The two passwords are not the same.'); return }
   btn.disabled=true; btn.textContent='Saving'; err('');
   try{ await open(await setPassword(cur,nw)) }
   catch(x){ btn.disabled=false; btn.textContent='Save And Open The Atlas'; if(x.status===401){ save(null); gate('Your sign-in has ended. Please sign in again.'); return } err(x.status?(x.message||'The password could not be saved.'):'The sign-in service could not be reached. Try again in a moment.') } });
  $('#gnew').focus(); }
 async function resume(){ try{ await open(await call('GET','session')) }catch(x){ save(null); gate(x.code==='not-listed'?'This email has been blocked. Ask the administrator.':x.status===401?'Your sign-in has ended. Please sign in again.':x.code==='must-change'?'Sign in again to choose your password.':'The sign-in service could not be reached. Try again in a moment.') } }
 // first run: nobody is administrator yet. Whoever holds the portal key creates the owner account here.
 function setupForm(){ document.body.classList.add('locked'); document.title='Set Up | Sector Journey Atlas';
  app.innerHTML='<form id="gate" autocomplete="on" novalidate><h1>Set Up The Administrator</h1><p class="gok" role="status">This atlas has no administrator yet. Create the owner account. This screen appears only once.</p><label for="sname">Full Name<input id="sname" name="name" type="text" autocomplete="name" required></label><label for="smail">Email<input id="smail" name="email" type="email" autocomplete="username" required></label><label for="spw">Password<input id="spw" name="new-password" type="password" autocomplete="new-password" required></label><label for="spw2">Password Again<input id="spw2" name="new-password-2" type="password" autocomplete="new-password" required></label><label for="skey">Portal Key<input id="skey" name="portal-key" type="password" autocomplete="off" required></label><button '+BTN+'>Create The Owner Account</button><p class="gmsg" id="gerr" role="alert"></p><p class="gmsg">Password: at least 8 characters, with a letter and a number. The portal key is the long code kept by the person who built this atlas.</p></form>';
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const err=m=>{ $('#gerr').textContent=m||'' }, btn=$('#gate button[type=submit]');
   const nm=$('#sname').value.trim(), em=$('#smail').value.trim().toLowerCase(), pw=$('#spw').value, key=$('#skey').value.trim();
   if(!nm){ err('Enter your full name.'); return } if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)){ err('Enter a full email address.'); return }
   if(!pw){ err('Enter a password.'); return } if(pw!==$('#spw2').value){ err('The two passwords are not the same.'); return } if(!key){ err('Paste the portal key.'); return }
   btn.disabled=true; btn.textContent='Setting Up'; err('');
   try{ const j=await call('POST','setup',{email:em,full_name:nm,password:pw,key}); save(j.token); await open(j) }
   catch(x){ btn.disabled=false; btn.textContent='Create The Owner Account'; if(x.code==='done'){ gate('The administrator is already set up. Sign in.'); return } err(x.status?(x.message||'Setup did not work.'):'The service could not be reached. Try again in a moment.') } });
  $('#sname').focus(); }
 (async()=>{ TOK=load(); if(ok&&TOK){ await resume(); return }
  if(ok){ try{ const st=await call('GET','setup/status'); if(st&&st.needed){ setupForm(); return } }catch(_){ } }
  gate() })();
})();
</script>''' % dict(ct=base64.b64encode(ct).decode(), api=json.dumps(API), iv=base64.b64encode(iv).decode())

out = t[:a] + BOOT + t[b + len('</script>'):]
assert '/*DATA*/' not in out and base64.b64encode(K).decode() not in out, 'plaintext leak'
open('index.pg.html', 'w', encoding='utf-8').write(out)
import hashlib
os.makedirs('app/lib', exist_ok=True)
open('app/lib/keycheck.mjs', 'w').write('// Fingerprint (SHA-256) of the portal key that matches public/index.html. Not the key itself.\nexport const KEY_SHA256 = %s;\n' % json.dumps(hashlib.sha256(base64.b64encode(K)).hexdigest()))

os.makedirs('app/public', exist_ok=True)
open('app/public/index.html', 'w', encoding='utf-8').write(out)
csp = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
H = [('Content-Security-Policy', csp), ('X-Content-Type-Options', 'nosniff'), ('X-Frame-Options', 'DENY'),
     ('Referrer-Policy', 'no-referrer'), ('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')]
json.dump({'rewrites': [{'source': '/api/(.*)', 'destination': '/api/index?__p=$1'}],
           'headers': [{'source': '/(.*)', 'headers': [{'key': k, 'value': v} for k, v in H]}]}, open('app/vercel.json', 'w'), indent=1)
print('html', len(out), 'cipher', len(ct), 'api', API)
