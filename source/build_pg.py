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
 async function open(j){ const key=await crypto.subtle.importKey('raw',b64(j.k),{name:'AES-GCM'},false,['decrypt']);
   const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64(IV)},key,b64(document.getElementById('enc').textContent));
   const txt=await new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
   window.__ATLAS_USER=j.me.username; window.ATLAS_AUTH={me:j.me,api,signOut};
   const s=document.createElement('script'); s.textContent=txt; document.body.appendChild(s) }
 const BTN='class="btn" type="submit" style="background:var(--green);border-color:var(--green);color:#fff;font-weight:600;min-height:44px"';
 function gate(note){ document.body.classList.add('locked'); document.title='Sign In | Sector Journey Atlas';
  app.innerHTML='<form id="gate" autocomplete="on" novalidate><h1>Sign In</h1><p>Enter your work email. If it is on the access list, we will email you a sign-in code.</p><label for="gmail">Email<input id="gmail" name="email" type="email" autocomplete="email" required></label><button '+BTN+'>Send Sign-In Code</button><p class="gmsg" id="gerr" role="alert"></p><p class="gmsg">Access is given by the administrator. There is no password.</p></form>';
  const err=m=>{ $('#gerr').textContent=m||'' }; if(note) err(note);
  if(!ok){ err('This browser is too old to open the atlas. Please update it and try again.'); return }
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const em=$('#gmail').value.trim().toLowerCase(), btn=$('#gate button[type=submit]');
   if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)){ err('Enter a full email address, for example name@organisation.sa.'); return }
   btn.disabled=true; btn.textContent='Checking'; err('');
   try{ await call('POST','auth/request',{email:em}); sent(em) }
   catch(x){ btn.disabled=false; btn.textContent='Send Sign-In Code';
     err(x.code==='not-listed'?'This email is not on the access list. Ask the administrator to add you.':x.code==='wait'?'A code was sent a moment ago. Check your email, or wait a minute and try again.':x.code==='no-mail'?'The email service is not set up yet. Tell the administrator.':x.status?'The sign-in email could not be sent. Try again in a moment.':'The sign-in service could not be reached. Check your connection and try again.') } });
  $('#gmail').focus(); }
 function sent(em){ app.innerHTML='<form id="gate" autocomplete="off" novalidate><h1>Check Your Email</h1><p class="gok" role="status">We sent a 6-digit code to <b></b>. It works for 10 minutes.</p><label for="gcode">Code from the email<input id="gcode" class="gcode" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label><button '+BTN+'>Sign In</button><p class="gmsg" id="gerr" role="alert"></p><button type="button" class="glink" id="gback">Use a different email</button></form>';
  $('#gate .gok b').textContent=em; $('#gback').onclick=()=>gate();
  $('#gate').addEventListener('submit',async e=>{ e.preventDefault(); const code=$('#gcode').value.replace(/\D+/g,''), btn=$('#gate button[type=submit]'); if(code.length!==6){ $('#gerr').textContent='Enter the 6-digit code from the email.'; return }
   btn.disabled=true; btn.textContent='Opening';
   try{ await verify(em,code) }
   catch(x){ btn.disabled=false; btn.textContent='Sign In'; $('#gerr').textContent='That code did not work. It may have expired or been used. Check it, or go back and ask for a new one.'; } });
  $('#gcode').focus(); }
 async function verify(em,code){ const j=await call('POST','auth/verify',{email:em,code}); save(j.token); await open(j) }
 async function resume(){ try{ await open(await call('GET','session')) }catch(x){ save(null); gate(x.code==='not-listed'?'This email is not on the access list, or it has been blocked. Ask the administrator.':x.status===401?'Your sign-in has ended. Please sign in again.':'The sign-in service could not be reached. Try again in a moment.') } }
 (async()=>{ const m=/^#signin=([^:]+):(\d{6})$/.exec(location.hash);
  if(m){ history.replaceState(null,'',location.pathname+'#home');
    if(ok){ try{ await verify(decodeURIComponent(m[1]).toLowerCase(),m[2]); return }catch(_){ gate('That sign-in link did not work. It may have expired or been used. Ask for a new code.'); return } } }
  TOK=load(); if(ok&&TOK){ await resume(); return }
  gate() })();
})();
</script>''' % dict(ct=base64.b64encode(ct).decode(), api=json.dumps(API), iv=base64.b64encode(iv).decode())

out = t[:a] + BOOT + t[b + len('</script>'):]
assert '/*DATA*/' not in out and base64.b64encode(K).decode() not in out, 'plaintext leak'
open('index.pg.html', 'w', encoding='utf-8').write(out)

os.makedirs('app/public', exist_ok=True)
open('app/public/index.html', 'w', encoding='utf-8').write(out)
csp = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
H = [('Content-Security-Policy', csp), ('X-Content-Type-Options', 'nosniff'), ('X-Frame-Options', 'DENY'),
     ('Referrer-Policy', 'no-referrer'), ('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')]
json.dump({'rewrites': [{'source': '/api/(.*)', 'destination': '/api/index?__p=$1'}],
           'headers': [{'source': '/(.*)', 'headers': [{'key': k, 'value': v} for k, v in H]}]}, open('app/vercel.json', 'w'), indent=1)
print('html', len(out), 'cipher', len(ct), 'api', API)
