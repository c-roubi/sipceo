package main

// ============================================================================
// EMBEDDED UI FILES — index.html, app.js, style.css
// ============================================================================

var indexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SipCeo V2 — SIP Security Auditor</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <div class="app">
        <header class="header">
            <div class="header-left">
                <h1 class="logo">Sip<span class="accent">Ceo</span> V2</h1>
                <span class="subtitle">SIP/VoIP Security Auditor</span>
            </div>
            <div class="header-right">
                <span class="status-badge" id="statusBadge">IDLE</span>
            </div>
        </header>

        <div class="main-layout">
            <aside class="panel controls-panel">
                <h2 class="panel-title">Configuration</h2>
                <div class="form-group">
                    <label>Targets</label>
                    <textarea id="targets" rows="6" placeholder="192.168.1.10:5060"></textarea>
                </div>
                <div class="form-row">
                    <div class="form-group">
                        <label>Ext From</label>
                        <input type="number" id="extFrom" value="100" min="1">
                    </div>
                    <div class="form-group">
                        <label>Ext To</label>
                        <input type="number" id="extTo" value="9999" min="1">
                    </div>
                </div>
                <div class="form-group">
                    <label>Transport</label>
                    <div class="btn-group" id="transportGroup">
                        <button class="btn-option active" data-value="udp">UDP</button>
                        <button class="btn-option" data-value="tcp">TCP</button>
                        <button class="btn-option" data-value="tls">TLS</button>
                    </div>
                </div>
                <div class="form-group">
                    <label>Mode</label>
                    <div class="btn-group" id="modeGroup">
                        <button class="btn-option" data-value="enumerate">Enumerate</button>
                        <button class="btn-option" data-value="crack">Crack</button>
                        <button class="btn-option active" data-value="full">Full Audit</button>
                    </div>
                </div>
                <div class="form-group">
                    <label>Threads</label>
                    <input type="number" id="threads" value="10" min="1" max="100">
                </div>
                <div class="form-group">
                    <label>Test Call Number</label>
                    <input type="text" id="testCall" placeholder="e.g. 200 (internal lab ext)">
                </div>
                <div class="form-group">
                    <label>Wordlist File (optional)</label>
                    <input type="text" id="wordlist" placeholder="path/to/wordlist.txt">
                </div>
                <div class="form-actions">
                    <button class="btn btn-primary" id="btnStart" onclick="startScan()">Start Scan</button>
                    <button class="btn btn-danger" id="btnStop" onclick="stopScan()" disabled>Stop</button>
                </div>
            </aside>

            <main class="panel results-panel">
                <div class="stats-bar">
                    <div class="stat-card">
                        <div class="stat-value" id="statExtensions">0</div>
                        <div class="stat-label">Extensions</div>
                    </div>
                    <div class="stat-card stat-success">
                        <div class="stat-value" id="statRegistered">0</div>
                        <div class="stat-label">Registered</div>
                    </div>
                    <div class="stat-card stat-call">
                        <div class="stat-value" id="statCalls">0</div>
                        <div class="stat-label">Calls OK</div>
                    </div>
                    <div class="stat-card stat-vuln">
                        <div class="stat-value" id="statVulns">0</div>
                        <div class="stat-label">Vulns</div>
                    </div>
                </div>

                <div class="tabs">
                    <button class="tab active" onclick="switchTab('log',this)">Live Log</button>
                    <button class="tab" onclick="switchTab('sessions',this)">Sessions</button>
                    <button class="tab" onclick="switchTab('vulns',this)">Vulnerabilities</button>
                    <button class="tab" onclick="switchTab('calls',this)">Call Results</button>
                </div>

                <div class="tab-content" id="tabLog">
                    <div class="log-container" id="logContainer"></div>
                </div>
                <div class="tab-content hidden" id="tabSessions">
                    <table class="results-table">
                        <thead><tr>
                            <th>Server</th><th>Port</th><th>Extension</th>
                            <th>Password</th><th>Exploit</th><th>Transport</th>
                        </tr></thead>
                        <tbody id="sessionsBody"></tbody>
                    </table>
                </div>
                <div class="tab-content hidden" id="tabVulns">
                    <table class="results-table">
                        <thead><tr>
                            <th>Server</th><th>Port</th><th>Vulnerability</th><th>Severity</th>
                        </tr></thead>
                        <tbody id="vulnsBody"></tbody>
                    </table>
                </div>
                <div class="tab-content hidden" id="tabCalls">
                    <table class="results-table">
                        <thead><tr>
                            <th>Server</th><th>Caller</th><th>Destination</th>
                            <th>Status</th><th>Reason</th>
                        </tr></thead>
                        <tbody id="callsBody"></tbody>
                    </table>
                </div>
            </main>
        </div>
    </div>
    <script src="/app.js"></script>
</body>
</html>`

var appJS = `var eventSource=null,statsInterval=null;
function startScan(){
    var t=document.getElementById("targets").value.trim();
    if(!t){addLog("error","[!] Please enter at least one target");return;}
    var transport=(document.querySelector("#transportGroup .active")||{}).dataset;
    transport=transport?transport.value:"udp";
    var mode=(document.querySelector("#modeGroup .active")||{}).dataset;
    mode=mode?mode.value:"full";
    var params="targets="+encodeURIComponent(t)
        +"&ext_from="+document.getElementById("extFrom").value
        +"&ext_to="+document.getElementById("extTo").value
        +"&transport="+transport
        +"&mode="+mode
        +"&threads="+document.getElementById("threads").value
        +"&test_call="+encodeURIComponent(document.getElementById("testCall").value)
        +"&wordlist="+encodeURIComponent(document.getElementById("wordlist").value);
    fetch("/api/start",{method:"POST",body:params,
        headers:{"Content-Type":"application/x-www-form-urlencoded"}})
    .then(function(r){return r.json()})
    .then(function(data){
        if(data.status==="started"){setRunning(true);connectSSE();startStatsPolling();addLog("info","[*] Scan started...");}
        else if(data.status==="already_running"){addLog("error","[!] Scan already running");}
    }).catch(function(err){addLog("error","[!] Failed to start: "+err);});
}
function stopScan(){
    fetch("/api/stop",{method:"POST"}).then(function(r){return r.json()})
    .then(function(){setRunning(false);addLog("info","[*] Scan stopped");});
}
function setRunning(r){
    document.getElementById("btnStart").disabled=r;
    document.getElementById("btnStop").disabled=!r;
    var b=document.getElementById("statusBadge");
    b.textContent=r?"SCANNING":"IDLE";
    b.className="status-badge"+(r?" running":"");
}
function connectSSE(){
    if(eventSource)eventSource.close();
    eventSource=new EventSource("/api/events");
    eventSource.onmessage=function(e){
        try{var ev=JSON.parse(e.data);handleEvent(ev);}catch(err){}
    };
    eventSource.onerror=function(){setTimeout(connectSSE,3000);};
}
function handleEvent(ev){
    addLog(ev.type,ev.message);
    if(ev.type==="complete"){setRunning(false);stopStatsPolling();loadResults();}
    if(ev.type==="success")loadResults();
}
function addLog(type,msg){
    var c=document.getElementById("logContainer");
    var d=document.createElement("div");
    d.className="log-entry log-"+type;
    var t=new Date().toLocaleTimeString();
    d.innerHTML="<span class=\"log-time\">"+t+"</span> "+escapeHtml(msg);
    c.appendChild(d);c.scrollTop=c.scrollHeight;
    while(c.children.length>500)c.removeChild(c.firstChild);
}
function escapeHtml(t){var d=document.createElement("div");d.textContent=t;return d.innerHTML;}
function startStatsPolling(){statsInterval=setInterval(updateStats,1000);}
function stopStatsPolling(){if(statsInterval)clearInterval(statsInterval);}
function updateStats(){
    fetch("/api/stats").then(function(r){return r.json()}).then(function(d){
        document.getElementById("statExtensions").textContent=d.extensions_found||0;
        document.getElementById("statRegistered").textContent=d.registered||0;
        document.getElementById("statCalls").textContent=d.calls_successful||0;
        document.getElementById("statVulns").textContent=d.vulns_found||0;
        if(!d.running){setRunning(false);stopStatsPolling();}
    }).catch(function(){});
}
function loadResults(){
    fetch("/api/results").then(function(r){return r.json()}).then(function(data){
        var sb=document.getElementById("sessionsBody");sb.innerHTML="";
        if(data.sessions){data.sessions.forEach(function(line){
            if(!line)return;var p=line.split(":");if(p.length<6)return;
            var r=document.createElement("tr");
            r.innerHTML="<td>"+esc(p[0])+"</td><td>"+esc(p[1])+"</td><td>"+esc(p[2])+"</td><td>"+esc(p[3]||"(empty)")+"</td><td><span class=\"badge badge-"+getBadge(p[4])+"\">"+esc(p[4])+"</span></td><td>"+esc(p[5])+"</td>";
            sb.appendChild(r);
        });}
        var vb=document.getElementById("vulnsBody");vb.innerHTML="";
        if(data.vulnerabilities){data.vulnerabilities.forEach(function(line){
            if(!line)return;var p=line.split(":");if(p.length<4)return;
            var r=document.createElement("tr");
            r.innerHTML="<td>"+esc(p[0])+"</td><td>"+esc(p[1])+"</td><td>"+esc(p[2])+"</td><td><span class=\"severity severity-"+p[3].toLowerCase()+"\">"+esc(p[3])+"</span></td>";
            vb.appendChild(r);
        });}
        var cb=document.getElementById("callsBody");cb.innerHTML="";
        if(data.calls){data.calls.forEach(function(line){
            if(!line)return;var p=line.split(":");if(p.length<6)return;
            var r=document.createElement("tr");
            r.innerHTML="<td>"+esc(p[0])+"</td><td>"+esc(p[2])+"</td><td>"+esc(p[3])+"</td><td>"+esc(p[4])+"</td><td>"+esc(p[5])+"</td>";
            cb.appendChild(r);
        });}
    }).catch(function(){});
}
function esc(t){return escapeHtml(t);}
function getBadge(e){
    if(e==="no_auth")return"critical";if(e==="empty_pass")return"high";
    if(e==="default_cred")return"medium";return"info";
}
function switchTab(tab,el){
    var tabs=document.querySelectorAll(".tab");
    for(var i=0;i<tabs.length;i++)tabs[i].classList.remove("active");
    var contents=document.querySelectorAll(".tab-content");
    for(var i=0;i<contents.length;i++)contents[i].classList.add("hidden");
    el.classList.add("active");
    var id="tab"+tab.charAt(0).toUpperCase()+tab.slice(1);
    document.getElementById(id).classList.remove("hidden");
    if(tab!=="log")loadResults();
}
(function(){
    var groups=document.querySelectorAll(".btn-group");
    for(var g=0;g<groups.length;g++){
        var btns=groups[g].querySelectorAll(".btn-option");
        for(var b=0;b<btns.length;b++){
            btns[b].addEventListener("click",function(){
                var siblings=this.parentNode.querySelectorAll(".btn-option");
                for(var s=0;s<siblings.length;s++)siblings[s].classList.remove("active");
                this.classList.add("active");
            });
        }
    }
})();
function loadConfig(){
    fetch("/api/config").then(function(r){return r.json()}).then(function(cfg){
        if(cfg.ext_range_from)document.getElementById("extFrom").value=cfg.ext_range_from;
        if(cfg.ext_range_to)document.getElementById("extTo").value=cfg.ext_range_to;
        if(cfg.threads)document.getElementById("threads").value=cfg.threads;
        if(cfg.test_call_number)document.getElementById("testCall").value=cfg.test_call_number;
        if(cfg.wordlist_file)document.getElementById("wordlist").value=cfg.wordlist_file;
        if(cfg.transport){
            var btns=document.querySelectorAll("#transportGroup .btn-option");
            for(var i=0;i<btns.length;i++){
                btns[i].classList.remove("active");
                if(btns[i].dataset.value===cfg.transport)btns[i].classList.add("active");
            }
        }
        if(cfg.mode){
            var btns=document.querySelectorAll("#modeGroup .btn-option");
            for(var i=0;i<btns.length;i++){
                btns[i].classList.remove("active");
                if(btns[i].dataset.value===cfg.mode)btns[i].classList.add("active");
            }
        }
        if(cfg.targets_file&&cfg.targets_file!=="targets.txt"){
            document.getElementById("targets").placeholder="Using file: "+cfg.targets_file;
        }
    }).catch(function(){});
    fetch("/api/targets").then(function(r){return r.json()}).then(function(d){
        if(d.content){document.getElementById("targets").value=d.content;}
    }).catch(function(){});
}
loadConfig();`

var styleCSS = `
:root{--bg-primary:#0a0e17;--bg-secondary:#111827;--bg-card:#1a2332;--bg-input:#0d1520;--border:#1e2d3d;--text-primary:#e2e8f0;--text-secondary:#8892a4;--accent:#3b82f6;--accent-hover:#2563eb;--success:#10b981;--danger:#ef4444;--warning:#f59e0b;--call:#8b5cf6;--font:'Segoe UI',system-ui,-apple-system,sans-serif;--mono:'Cascadia Code','Fira Code','JetBrains Mono',monospace;--radius:8px}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:var(--font);background:var(--bg-primary);color:var(--text-primary);min-height:100vh}
.app{max-width:1400px;margin:0 auto;padding:16px}
.header{display:flex;justify-content:space-between;align-items:center;padding:16px 24px;background:var(--bg-secondary);border:1px solid var(--border);border-radius:var(--radius);margin-bottom:16px}
.logo{font-size:1.5rem;font-weight:700}.accent{color:var(--accent)}
.subtitle{color:var(--text-secondary);font-size:.85rem;margin-left:12px}
.status-badge{padding:6px 16px;border-radius:20px;font-size:.75rem;font-weight:600;letter-spacing:1px;background:var(--bg-card);border:1px solid var(--border);color:var(--text-secondary)}
.status-badge.running{background:rgba(16,185,129,.15);border-color:var(--success);color:var(--success);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.6}}
.main-layout{display:grid;grid-template-columns:320px 1fr;gap:16px}
.panel{background:var(--bg-secondary);border:1px solid var(--border);border-radius:var(--radius);padding:20px}
.panel-title{font-size:1rem;font-weight:600;margin-bottom:16px;color:var(--text-primary)}
.form-group{margin-bottom:14px}
.form-group label{display:block;font-size:.8rem;font-weight:500;color:var(--text-secondary);margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px}
.form-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
input,textarea{width:100%;padding:10px 12px;background:var(--bg-input);border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:var(--mono);font-size:.85rem;transition:border-color .2s}
input:focus,textarea:focus{outline:none;border-color:var(--accent)}
textarea{resize:vertical}
.btn-group{display:flex;gap:4px;background:var(--bg-input);border-radius:6px;padding:3px}
.btn-option{flex:1;padding:8px;background:transparent;border:none;border-radius:4px;color:var(--text-secondary);font-size:.8rem;font-weight:500;cursor:pointer;transition:all .2s}
.btn-option.active{background:var(--accent);color:#fff}
.btn-option:hover:not(.active){color:var(--text-primary);background:rgba(255,255,255,.05)}
.form-actions{display:flex;gap:8px;margin-top:20px}
.btn{flex:1;padding:12px;border:none;border-radius:6px;font-size:.9rem;font-weight:600;cursor:pointer;transition:all .2s}
.btn:disabled{opacity:.4;cursor:not-allowed}
.btn-primary{background:var(--accent);color:#fff}
.btn-primary:hover:not(:disabled){background:var(--accent-hover)}
.btn-danger{background:transparent;color:var(--danger);border:1px solid var(--danger)}
.btn-danger:hover:not(:disabled){background:rgba(239,68,68,.1)}
.stats-bar{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}
.stat-card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);padding:16px;text-align:center}
.stat-value{font-size:1.8rem;font-weight:700;color:var(--accent)}
.stat-label{font-size:.75rem;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.5px;margin-top:4px}
.stat-success .stat-value{color:var(--success)}
.stat-call .stat-value{color:var(--call)}
.stat-vuln .stat-value{color:var(--danger)}
.tabs{display:flex;gap:2px;margin-bottom:12px}
.tab{padding:10px 20px;background:var(--bg-card);border:1px solid var(--border);border-bottom:none;border-radius:6px 6px 0 0;color:var(--text-secondary);cursor:pointer;font-size:.85rem;font-weight:500;transition:all .2s}
.tab.active{background:var(--bg-input);color:var(--accent);border-color:var(--accent)}
.tab:hover:not(.active){color:var(--text-primary)}
.tab-content{background:var(--bg-input);border:1px solid var(--border);border-radius:0 var(--radius) var(--radius) var(--radius);min-height:400px}
.hidden{display:none}
.log-container{height:450px;overflow-y:auto;padding:12px;font-family:var(--mono);font-size:.8rem;line-height:1.6}
.log-entry{padding:2px 8px;border-radius:3px}
.log-time{color:var(--text-secondary)}
.log-info{color:var(--text-secondary)}
.log-found{color:var(--accent)}
.log-success{color:var(--success);background:rgba(16,185,129,.08)}
.log-vuln{color:var(--warning);background:rgba(245,158,11,.08)}
.log-call{color:var(--call);background:rgba(139,92,246,.08)}
.log-error{color:var(--danger)}
.log-complete{color:var(--success);font-weight:600}
.results-table{width:100%;border-collapse:collapse;font-size:.85rem}
.results-table th{padding:12px;text-align:left;color:var(--text-secondary);font-weight:500;text-transform:uppercase;font-size:.75rem;letter-spacing:.5px;border-bottom:1px solid var(--border)}
.results-table td{padding:10px 12px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:.8rem}
.results-table tr:hover td{background:rgba(255,255,255,.02)}
.badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.5px}
.badge-critical{background:rgba(239,68,68,.15);color:var(--danger)}
.badge-high{background:rgba(245,158,11,.15);color:var(--warning)}
.badge-medium{background:rgba(59,130,246,.15);color:var(--accent)}
.badge-info{background:rgba(255,255,255,.08);color:var(--text-secondary)}
.severity{padding:3px 10px;border-radius:12px;font-size:.7rem;font-weight:600}
.severity-critical{background:rgba(239,68,68,.15);color:var(--danger)}
.severity-high{background:rgba(245,158,11,.15);color:var(--warning)}
.severity-medium{background:rgba(59,130,246,.15);color:var(--accent)}
::-webkit-scrollbar{width:6px}
::-webkit-scrollbar-track{background:var(--bg-input)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
@media(max-width:900px){.main-layout{grid-template-columns:1fr}.stats-bar{grid-template-columns:repeat(2,1fr)}}
`
