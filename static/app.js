const $=s=>document.querySelector(s);let stream=null,payload="";
const steps=["Sender enters message","AES-128 encryption","Encrypted QR generated","QR shared to receiver","Receiver scans QR","Sender authentication requested","Fingerprint verified","Message decrypted"];
$('#flow').innerHTML=steps.map((s,i)=>`<div><b>${i+1}.</b> ${s}</div>`).join('<span>➜</span>');
function show(id){document.querySelectorAll('main section').forEach(s=>s.hidden=s.id!==id);
 document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('on',a.dataset.t===id));if(id!=='scan')stopCam();
 if(id==='register'||id==='encrypt')loadSenders();}
document.querySelectorAll('nav a').forEach(a=>a.onclick=()=>show(a.dataset.t));
function toast(m,ok=true){const t=$('#toast');t.textContent=(ok?'✅ ':'❌ ')+m;t.className=ok?'ok':'bad';t.hidden=false;clearTimeout(t.h);t.h=setTimeout(()=>t.hidden=true,5000);}
async function api(u,b){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
 const d=await r.json();if(!r.ok)throw new Error(d.error||'Request failed');return d;}
function badge(el,txt,cls){el.textContent=txt;el.className='badge '+cls;}
const bioOK=()=>window.PublicKeyCredential&&PublicKeyCredential.parseCreationOptionsFromJSON;

async function loadSenders(){const l=await (await fetch('/api/senders')).json();
 $('#senderList').innerHTML=l.length?l.map(s=>`🖐️ <b>${s.name}</b> — ${s.email}`).join('<br>'):'No senders registered yet.';
 $('#eSender').innerHTML=l.length?l.map(s=>`<option value="${s.id}">${s.name} (${s.email})</option>`).join(''):'<option value="">-- register a sender first --</option>';}

$('#regForm').onsubmit=async e=>{e.preventDefault();
 if(!bioOK())return toast('Browser lacks WebAuthn support. Use latest Chrome/Edge on localhost.',false);
 try{const o=await api('/api/register/options',{name:$('#rName').value,email:$('#rEmail').value});
  const c=await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(o)});
  await api('/api/register/verify',{credential:c.toJSON()});
  toast('Sender registered with fingerprint!');e.target.reset();loadSenders();
 }catch(x){toast(x.name==='NotAllowedError'?'Fingerprint prompt cancelled or timed out.':x.message,false);}};

$('#eMsg').oninput=e=>$('#cnt').textContent=e.target.value.length+'/250';
$('#encForm').onsubmit=async e=>{e.preventDefault();
 try{const d=await api('/api/encrypt',{sender_id:+$('#eSender').value,message:$('#eMsg').value});
  $('#qrImg').src=d.qr;$('#dl').href=d.qr;$('#ctBox').textContent=d.ciphertext;$('#encOut').hidden=false;
  toast('Message encrypted and QR generated.');$('#eMsg').value='';$('#cnt').textContent='0/250';
 }catch(x){toast(x.message,false);}};

async function scanBlob(b){const fd=new FormData();fd.append('image',b);
 try{const r=await fetch('/api/scan',{method:'POST',body:fd});const d=await r.json();if(!r.ok)throw new Error(d.error);
  payload=d.payload;$('#status').hidden=false;$('#result').hidden=true;$('#sName').textContent=d.sender;
  badge($('#s1'),'Valid encrypted QR','ok-b');badge($('#s2'),'Pending','wait');$('#authBtn').hidden=false;
  toast('QR code scanned. Sender authentication required.');stopCam();
 }catch(x){$('#status').hidden=true;toast(x.message,false);}}
$('#qrFile').onchange=e=>{if(e.target.files[0])scanBlob(e.target.files[0]);};
$('#camBtn').onclick=async()=>{try{stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}});
 $('#vid').srcObject=stream;$('#vid').hidden=false;$('#capBtn').hidden=false;}catch{toast('Camera unavailable or permission denied.',false);}};
$('#capBtn').onclick=()=>{const v=$('#vid'),c=$('#cv');c.width=v.videoWidth;c.height=v.videoHeight;
 c.getContext('2d').drawImage(v,0,0);c.toBlob(scanBlob,'image/png');};
function stopCam(){if(stream)stream.getTracks().forEach(t=>t.stop());stream=null;$('#vid').hidden=true;$('#capBtn').hidden=true;}

$('#authBtn').onclick=async()=>{
 if(!bioOK())return toast('Browser lacks WebAuthn support.',false);
 try{const o=await api('/api/auth/options',{payload});
  const c=await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(o)});
  const d=await api('/api/auth/verify',{payload,credential:c.toJSON()});
  badge($('#s2'),'Authenticated ✔','ok-b');$('#plain').textContent=d.message;$('#result').hidden=false;
  $('#authBtn').hidden=true;toast('Fingerprint verified. Message decrypted.');
 }catch(x){badge($('#s2'),'Access denied ✖','bad-b');$('#result').hidden=true;
  toast(x.name==='NotAllowedError'?'Access denied: fingerprint not verified.':x.message,false);}};
show('home');
