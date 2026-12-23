//! Embedded std-only HTTP UI: `xtrax ui [--port N]`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">

<title>xtrax ui</title>
<style>:root{--b:#050505;--p:#0a0a0a;--p2:#101010;--l:#232323;--t:#f5f5f5;--d:#8a8a8a;--f:#555555;--s:system-ui,"Segoe UI",Inter,sans-serif;--m:ui-monospace,Consolas,monospace}*{box-sizing:border-box}body{background:var(--b);color:var(--t);font-family:var(--s);margin:0;}.wrap{max-width:920px;margin:0 auto;padding:26px 22px 40px}header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;padding-bottom:16px;border-bottom:1px solid var(--l)}.wordmark{font-size:30px;font-weight:800;letter-spacing:-.035em;line-height:1;text-transform:uppercase}.wordmark span{color:var(--d);font-weight:400}.micro{font-size:10px;letter-spacing:.22em;color:var(--d)}.hstatus{display:flex;align-items:center;gap:8px;font-size:11px;color:var(--d);white-space:nowrap}.dot{width:8px;height:8px;border-radius:50%;background:var(--t);animation:pulse 1.6s ease-in-out infinite}.dot.down{background:var(--f);animation:none}@keyframes pulse{0%,100%{opacity:1}50%{opacity:.2}}section{padding:20px 0 4px;border-bottom:1px solid var(--l)}h2{font-size:11px;font-weight:600;letter-spacing:.24em;color:var(--t);margin:0 0 14px}h2 .no{color:var(--f);margin-right:10px}.steps{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 16px}.step{font-size:11px;letter-spacing:.14em;border:1px solid var(--l);background:var(--p);padding:8px 12px;color:var(--d)}.step b{color:var(--t);font-weight:600}.a{color:var(--f);font-size:13px}label.flabel{display:block;margin:0 0 6px}select,input[type=text]{width:100%;background:var(--p);border:1px solid var(--l);color:var(--t);font-size:13px;padding:11px 12px;outline:none}select{margin-bottom:12px}input[type=text]:focus,select:focus{border-color:var(--t)}.row{display:flex;gap:8px}#jar-path{flex:1}button{font-size:12px;letter-spacing:.14em;padding:11px 20px;cursor:pointer}.primary{background:var(--t);border:1px solid var(--t);color:var(--b);font-weight:700}.primary:hover{background:var(--d);border-color:var(--d)}.primary:disabled,.ghost:disabled{opacity:.4;cursor:wait}.ghost{background:transparent;border:1px solid var(--l);color:var(--t)}.ghost:hover{border-color:var(--t)}.working{border:1px dashed var(--f);padding:12px 14px;margin-top:14px;font-size:12px;letter-spacing:.16em;color:var(--d)}[hidden]{display:none!important}.errbox{border:1px solid var(--t);padding:14px 16px;margin-top:14px}.errbox .k{font-size:10px;letter-spacing:.22em;color:var(--d);margin-bottom:6px}.errbox .v{font-weight:700;font-size:15px;word-break:break-all}.vword{font-size:clamp(44px,9vw,84px);font-weight:800;letter-spacing:-.04em;line-height:.95;word-break:break-all;margin:2px 0 6px}.vlabel{color:var(--d);font-size:14px;margin-bottom:18px}.confrow{display:flex;align-items:baseline;gap:16px}.confnum{font-size:42px;font-weight:700;letter-spacing:-.02em;line-height:1}.conftrack{flex:1;height:2px;background:var(--l)}.conffill{height:100%;width:0%;background:var(--t)}.markers{display:flex;flex-wrap:wrap;gap:6px;margin:14px 0 4px}.chip{border:1px solid var(--l);background:var(--p2);font-size:11px;padding:4px 9px;color:var(--t)}.stats{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--l);margin:16px 0 18px}.stat{padding:14px 16px;border-right:1px solid var(--l);background:var(--p)}.stat:last-child{border-right:0}.stat .k{font-size:10px;letter-spacing:.2em;color:var(--d)}.stat .v{font-size:22px;margin-top:7px;word-break:break-all}.sigrow{display:flex;align-items:baseline;gap:10px;padding:7px 0;font-size:13px}.leader{flex:1;border-bottom:1px dotted var(--f);transform:translateY(-4px)}.signame{color:var(--t);word-break:break-all}.sigval{color:var(--d)}.none{color:var(--f);font-size:12px;padding:6px 0}.actline{font-size:12px;color:var(--d);padding:3px 0;word-break:break-all}.actline .t{color:var(--f);margin-right:10px}.recentrow{display:flex;justify-content:space-between;gap:12px;width:100%;text-align:left;background:transparent;border:0;border-bottom:1px solid var(--l);color:var(--t);padding:11px 2px;cursor:pointer;font-size:12px;text-transform:none;letter-spacing:.02em}.recentrow:hover{background:var(--p2)}.recentrow .rmeta{color:var(--d);white-space:nowrap}footer{display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;padding-top:16px}@media(max-width:640px){.stats{grid-template-columns:1fr 1fr}.stat{border-bottom:1px solid var(--l)}.row{flex-wrap:wrap}.row input{flex-basis:100%}}.micro,h2,.step,.stat .k,.stat .v,.hstatus,.working,.confnum,.chip,.sigrow,.actline,.recentrow,button,select,input,.errbox .k{font-family:var(--m)}.micro,h2,.step,.stat .k,.working,.wordmark,button,.errbox .k{text-transform:uppercase}</style>
</head>
<body><div class="wrap"><header><div><div class="wordmark">xtrax<span>/ui</span></div><div class="micro" style="margin-top:7px">jar fingerprint console</div></div><div class="hstatus"><span class="dot" id="live-dot"></span><span id="hdr-status">link …</span></div></header><section><h2><span class="no">§01</span>Target</h2><div class="steps"><span class="step"><b>§01</b> Source</span><span class="a">→</span><span class="step"><b>§02</b> Scan</span><span class="a">→</span><span class="step"><b>§03</b> Signals</span></div><label class="flabel micro">known jars</label><select id="jar-list"><option value="">loading jar list …</option></select><label class="flabel micro">jar path</label><div class="row"><input id="jar-path" type="text" placeholder="C:\path\to\sample.jar"><button id="scan-btn" class="primary">Scan</button><button id="copy-btn" class="ghost" disabled>Copy JSON</button></div><div id="working" class="working" hidden>working …</div><div id="error-box" class="errbox" hidden><div class="k">scan failed</div><div class="v" id="error-text"></div></div></section><section><h2><span class="no">§02</span>Verdict</h2><div class="vword" id="verdict-word">—</div><div class="vlabel" id="verdict-label">no scan yet — pick a jar, then scan</div><div class="micro" style="margin-bottom:8px">confidence</div><div class="confrow"><div class="confnum" id="conf-num">—</div><div class="conftrack"><div class="conffill" id="conf-fill"></div></div></div><div class="markers" id="markers"></div><div class="stats"><div class="stat"><div class="k">classes</div><div class="v" id="stat-classes">—</div></div><div class="stat"><div class="k">entries</div><div class="v" id="stat-entries">—</div></div><div class="stat"><div class="k">newest_major</div><div class="v" id="stat-newest">—</div></div><div class="stat"><div class="k">error_count</div><div class="v" id="stat-errors">—</div></div></div></section><section><h2><span class="no">§03</span>Signals</h2><div id="signals"><div class="none">none</div></div></section><section><h2><span class="no">§04</span>Activity</h2><div id="activity"></div></section><section><h2><span class="no">§05</span>Recent</h2><div id="recent"><div class="none">no scans yet</div></div></section><footer><span class="micro">XTRAX · RV-002 / @@VERSION@@</span><span class="micro">local console · 127.0.0.1</span></footer></div><script>
(function(){
var input=document.getElementById('jar-path'), sel=document.getElementById('jar-list'),
btn=document.getElementById('scan-btn'), cpy=document.getElementById('copy-btn'),
work=document.getElementById('working'), errBox=document.getElementById('error-box'),
errText=document.getElementById('error-text'),
vword=document.getElementById('verdict-word'), vlabel=document.getElementById('verdict-label'),
confNum=document.getElementById('conf-num'), confFill=document.getElementById('conf-fill'),
mkEl=document.getElementById('markers'), sigEl=document.getElementById('signals'),
actEl=document.getElementById('activity'), recEl=document.getElementById('recent'),
hdrEl=document.getElementById('hdr-status'), dot=document.getElementById('live-dot');
var lastJson='', recents=[];
function stamp(){return new Date().toLocaleTimeString('en-GB');}
function fileName(p){var s=String(p).replace(/\\/g,'/');var i=s.lastIndexOf('/');return i>=0?s.slice(i+1):s;}
function pct(c){return (c===null||c===undefined||isNaN(c))?null:Math.round(Number(c)*100);}
function log(msg){
var d=document.createElement('div');d.className='actline';
d.innerHTML='<span class="t">'+stamp()+'</span>';
d.appendChild(document.createTextNode(String(msg)));
actEl.insertBefore(d,actEl.firstChild);
while(actEl.childNodes.length>30){actEl.removeChild(actEl.lastChild);}
}
function err(m){errText.textContent=m||'';errBox.hidden=!m;}
function setBusy(on,label){
btn.disabled=on;btn.textContent=on?'SCANNING':'Scan';
work.hidden=!on;
if(on){work.textContent='WORKING — SCANNING '+(label||'')+' …';}
}
function cell(id,val){document.getElementById(id).textContent=(val===null||val===undefined||val==='')?'-':String(val);}
function draw(data){
var v=data.verdict||{}, a=data.archive||{}, cv=data.class_version||{};
vword.textContent=v.family||'unmarked';
vlabel.textContent=v.label||data.stage||'fingerprint result';
var p=pct(v.confidence);
confNum.textContent=(p===null)?'-':(p+'%');
confFill.style.width=(p===null?'0%':p+'%');
mkEl.replaceChildren();
var mk=v.markers||[];
if(mk.length){mk.forEach(function(m){var c=document.createElement('span');c.className='chip';c.textContent=String(m);mkEl.appendChild(c);});}
else{mkEl.innerHTML='<span class="none">no markers</span>';}
cell('stat-classes',a.classes);cell('stat-entries',a.entries);
cell('stat-newest',cv.newest_major);cell('stat-errors',data.error_count);
sigEl.replaceChildren();
var sig=data.signals||[];
if(!sig.length){sigEl.innerHTML='<div class="none">none</div>';}
sig.forEach(function(s){
var row=document.createElement('div');row.className='sigrow';
var nm=document.createElement('span');nm.className='signame';nm.textContent=String(s.id||s.family||s.label||'?');
var ld=document.createElement('span');ld.className='leader';
var vl=document.createElement('span');vl.className='sigval';
vl.textContent=(s.confidence===null||s.confidence===undefined)?'':Number(s.confidence).toFixed(2);
row.appendChild(nm);row.appendChild(ld);row.appendChild(vl);sigEl.appendChild(row);
});
}
function drawRecent(){
recEl.replaceChildren();
if(!recents.length){recEl.innerHTML='<div class="none">no scans yet</div>';return;}
recents.forEach(function(r){
var b=document.createElement('button');b.type='button';b.className='recentrow';
var left=document.createElement('span');left.textContent=fileName(r.path);
var meta=document.createElement('span');meta.className='rmeta';
var v=r.data.verdict||{}, p=pct(v.confidence);
meta.textContent=(v.family||'unmarked')+' · '+(p===null?'-':p+'%')+' · '+r.time;
b.appendChild(left);b.appendChild(meta);
b.addEventListener('click',function(){
lastJson=JSON.stringify(r.data,null,2);cpy.disabled=false;
err('');draw(r.data);input.value=r.path;
log('cached: '+fileName(r.path));
});
recEl.appendChild(b);
});
}
function scan(){
var p=input.value.trim();
if(!p){err('enter a jar path');log('empty path');input.focus();return;}
err('');setBusy(true,fileName(p));log('scan requested: '+p);
fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path:p})})
.then(r=>r.json().then(d=>({ok:r.ok,status:r.status,data:d})))
.then(function(res){
setBusy(false);
if(!res.ok||(res.data&&res.data.error)){
var m=(res.data&&res.data.error)?res.data.error:('HTTP '+res.status);
err(m);log('scan failed: '+m);return;
}
lastJson=JSON.stringify(res.data,null,2);cpy.disabled=false;
draw(res.data);
recents.unshift({path:p,data:res.data,time:stamp()});
if(recents.length>20){recents.length=20;}
drawRecent();
var v=res.data.verdict||{}, pp=pct(v.confidence);
log('scan done: '+fileName(p)+' → '+(v.family||'unmarked')+' '+(pp===null?'-':pp+'%'));
})
.catch(function(e){setBusy(false);err(String(e));log('scan failed: '+String(e));});
}
function loadJars(){
fetch('/api/jars').then(r=>r.json()).then(function(d){
var jars=(d&&d.jars)||[];
sel.replaceChildren();
if(!jars.length){var o=document.createElement('option');o.value='';o.textContent='no jars found';sel.appendChild(o);}
jars.forEach(function(j){
var o=document.createElement('option');o.value=j.path;o.textContent=j.name+'  ·  '+j.path;sel.appendChild(o);
});
log('jars: '+jars.length);
}).catch(function(e){log('jar list failed: '+String(e));});
}
function fillFromSelect(){if(sel.value){input.value=sel.value;log('target set: '+fileName(sel.value));}}
sel.addEventListener('change',fillFromSelect);
sel.addEventListener('click',fillFromSelect);
btn.addEventListener('click',scan);
input.addEventListener('keydown',function(e){if(e.key==='Enter'){scan();}});
document.addEventListener('keydown',function(e){
if(e.key==='/'&&!/INPUT|TEXTAREA|SELECT/.test((document.activeElement||{}).tagName||'')){
e.preventDefault();input.focus();input.select();
}
});
cpy.addEventListener('click',function(){
if(!lastJson){log('copy failed: no scan JSON yet');return;}
try{
var pr=(navigator.clipboard&&navigator.clipboard.writeText)?navigator.clipboard.writeText(lastJson):null;
if(pr&&pr.then){pr.then(function(){log('copied JSON');},function(err){log('copy failed: '+String(err));});}
else{log('copy failed: clipboard unavailable');}
}catch(err){log('copy failed: '+String(err));}
});
function poll(){
fetch('/api/status').then(r=>r.json()).then(function(s){
dot.classList.remove('down');
hdrEl.textContent='live · up '+s.uptime_secs+'s · req '+s.requests;
}).catch(function(){dot.classList.add('down');hdrEl.textContent='offline';});
}
log('ui loaded');
loadJars();
poll();setInterval(poll,2000);
})();
</script>
</body>
</html>
"##;

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => out.push(b),
                    Err(_) => out.push(bytes[i]),
                }
                if u8::from_str_radix(hex, 16).is_ok() {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if url_decode(k) == name {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn open_browser(url: &str) {
    if std::env::var("XTRAX_UI_NO_BROWSER").ok().as_deref() == Some("1") {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}

fn scan_jar<F: Fn() -> Option<PathBuf>>(jar_arg: &str, find_rules: &F) -> Result<Value, String> {
    let jar = Path::new(jar_arg);
    if jar_arg.trim().is_empty() || !jar.is_file() {
        return Err(format!("jar not found: {}", jar.display()));
    }
    let rules_path = find_rules().ok_or_else(|| "rules/fingerprint.json not found".to_string())?;
    let raw = std::fs::read(&rules_path)
        .map_err(|e| format!("cannot read rules {}: {e}", rules_path.display()))?;
    let rules: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("rules are not JSON: {e}"))?;
    crate::fingerprint::scan(jar, &rules)
}

fn respond(
    stream: &mut std::net::TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn respond_json(
    stream: &mut std::net::TcpStream,
    status: u16,
    reason: &str,
    payload: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    respond(stream, status, reason, "application/json", &body)
}

fn is_jar(path: &Path) -> bool {
    path.extension()
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("jar"))
        .unwrap_or(false)
}

fn collect_jars() -> Vec<Value> {
    const CAP: usize = 200;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut found: Vec<PathBuf> = Vec::new();

    // corpus/ recursively (bounded depth), tools/fixtures/*.jar at top level.
    let mut stack: Vec<(PathBuf, usize)> = vec![(cwd.join("corpus"), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                if depth < 12 {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() && is_jar(&p) {
                found.push(p);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(cwd.join("tools").join("fixtures")) {
        for entry in entries.flatten() {
            let p = entry.path();
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) && is_jar(&p) {
                found.push(p);
            }
        }
    }

    found.sort();
    found.dedup();
    found.truncate(CAP);
    found
        .iter()
        .map(|p| {
            let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            json!({
                "path": p.display().to_string(),
                "name": name,
                "size": size
            })
        })
        .collect()
}

fn manifest_json() -> Value {
    json!({
        "stage": "manifest",
        "name": "xtrax-ui",
        "version": env!("CARGO_PKG_VERSION"),
        "reactive": true,
        "endpoints": [
            {
                "id": "scan",
                "method": "GET|POST",
                "path": "/api/scan",
                "input": {"path": "string (jar filesystem path)"},
                "output": "fingerprint stage JSON",
                "description": "Scan a jar and return its fingerprint (verdict, archive, class_version, signals). GET takes ?path=; POST takes a JSON body {\"path\": \"...\"}."
            },
            {
                "id": "status",
                "method": "GET",
                "path": "/api/status",
                "input": {},
                "output": "status JSON (native, commands, uptime_secs, requests)",
                "description": "Report server liveness, uptime and handled-request count."
            },
            {
                "id": "jars",
                "method": "GET",
                "path": "/api/jars",
                "input": {},
                "output": "{\"stage\":\"jars\",\"jars\":[{\"path\":...,\"name\":...,\"size\":...}]}",
                "description": "List known jars under corpus/ (recursive) and tools/fixtures/ (top level), capped at 200."
            },
            {
                "id": "manifest",
                "method": "GET",
                "path": "/api/manifest",
                "input": {},
                "output": "manifest JSON (this document)",
                "description": "Machine-readable capability description of this HTTP UI for AI/MCP clients."
            },
            {
                "id": "page",
                "method": "GET",
                "path": "/",
                "input": {},
                "output": "text/html console page",
                "description": "The interactive fingerprint console served at the root."
            }
        ],
        "notes": "Rust binary implements scan (fingerprint) only; Python stages (unpack/decompile/normalize/verify/patch) live behind xtrax.py CLI/MCP. transforms inventory is Python-scan-only."
    })
}

struct State {
    started: Instant,
    requests: AtomicU64,
}

impl State {
    fn new() -> Self {
        State {
            started: Instant::now(),
            requests: AtomicU64::new(0),
        }
    }
    fn bump(&self) -> u64 {
        self.requests.fetch_add(1, Ordering::SeqCst) + 1
    }
    fn snapshot(&self) -> Value {
        json!({
            "stage": "status",
            "native": true,
            "commands": ["info", "scan", "ui"],
            "uptime_secs": self.started.elapsed().as_secs(),
            "requests": self.requests.load(Ordering::SeqCst)
        })
    }
}

fn handle<F: Fn() -> Option<PathBuf>>(
    mut stream: std::net::TcpStream,
    find_rules: &F,
    state: &State,
) -> std::io::Result<()> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let read_half = stream.try_clone()?;
    let mut reader = BufReader::new(read_half);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    state.bump();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };

    // Headers: capture Content-Length, then read the body from the same
    // buffered reader so no buffered body bytes are lost.
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = String::new();
    if method == "POST" && content_length > 0 {
        if content_length > 1_048_576 {
            return respond_json(
                &mut stream,
                400,
                "Bad Request",
                &json!({"stage": "fingerprint", "error": "scan body too large"}),
            );
        }
        let mut buf = vec![0u8; content_length];
        match reader.read_exact(&mut buf) {
            Ok(()) => body = String::from_utf8_lossy(&buf).into_owned(),
            Err(_) => {
                return respond_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    &json!({"stage": "fingerprint", "error": "cannot read scan body"}),
                );
            }
        }
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let page = INDEX_HTML.replace("@@VERSION@@", env!("CARGO_PKG_VERSION"));
            respond(&mut stream, 200, "OK", "text/html; charset=utf-8", &page)
        }
        ("GET", "/api/status") => respond_json(&mut stream, 200, "OK", &state.snapshot()),
        ("GET", "/api/jars") => respond_json(
            &mut stream,
            200,
            "OK",
            &json!({"stage": "jars", "jars": collect_jars()}),
        ),
        ("GET", "/api/manifest") => respond_json(&mut stream, 200, "OK", &manifest_json()),
        ("GET", "/api/scan") => {
            let jar_arg = query_param(&query, "path").unwrap_or_default();
            match scan_jar(&jar_arg, find_rules) {
                Ok(payload) => respond_json(&mut stream, 200, "OK", &payload),
                Err(message) => respond_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    &json!({"stage": "fingerprint", "error": message}),
                ),
            }
        }
        ("POST", "/api/scan") => {
            let parsed: Result<Value, _> = serde_json::from_str(&body);
            let jar_arg = match parsed {
                Ok(v) => v
                    .get("path")
                    .and_then(|p| p.as_str())
                    .map(|s| s.to_string()),
                Err(_) => None,
            };
            let jar_arg = match jar_arg {
                Some(p) if !p.trim().is_empty() => p,
                _ => {
                    return respond_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({"stage": "fingerprint", "error": "missing path in scan body"}),
                    );
                }
            };
            match scan_jar(&jar_arg, find_rules) {
                Ok(payload) => respond_json(&mut stream, 200, "OK", &payload),
                Err(message) => respond_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    &json!({"stage": "fingerprint", "error": message}),
                ),
            }
        }
        _ => respond_json(
            &mut stream,
            404,
            "Not Found",
            &json!({"stage": "ui", "error": "not found"}),
        ),
    }
}

pub fn serve<F>(port: u16, find_rules: F) -> std::io::Result<()>
where
    F: Fn() -> Option<PathBuf>,
{
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let actual_port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{actual_port}/");
    eprintln!("xtrax ui: {url}");
    std::io::stderr().flush()?;
    open_browser(&url);
    let state = State::new();
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = handle(s, &find_rules, &state) {
                    eprintln!("xtrax ui: {e}");
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
