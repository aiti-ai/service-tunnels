function exposeForPort(p){return (state.live&&state.live.exposes||[]).filter((e)=>e.port===p);}
function renderPorts(){
  const c=document.getElementById('content');
  const ports=(state.live&&state.live.ports)||[];
  const exposes=(state.live&&state.live.exposes)||[];
  const allowToolDownload=state.status&&state.status.tools?state.status.tools.allowDownload:null;
  let html='';
  // allow-tool-download quick switch
  if(allowToolDownload!==null){
    const missing=(state.status&&state.status.tools&&state.status.tools.list||[]).filter((x)=>!x.source).map((x)=>x.name);
    html+='<label style="display:flex;align-items:center;gap:8px;margin-bottom:10px;cursor:pointer"><input type="checkbox" id="allowDl" '+(allowToolDownload?'checked':'')+'> '+esc(tr('ui.ports.allowDownload'))+(missing.length?' <span class="dim">('+esc(tr('ui.ports.toolsMissing'))+': '+esc(missing.join(', '))+')</span>':'')+'</label>';
  }
  // active exposes summary
  const running=exposes.filter((e)=>e.running);
  if(running.length){
    html+='<div class="card" style="border-color:var(--accent);padding:10px 12px;margin-bottom:10px">';
    html+='<div class="section-label">'+esc(tr('ui.ports.activeExposes'))+' ('+running.length+')</div>';
    html+=running.map((e)=>{
      const u=e.url||e.localUrl||e.baseUrl||e.domainUrl||'';
      return '<div class="row" style="padding:6px 0;cursor:default">'
        +'<span class="mono">127.0.0.1:'+e.port+'</span>'
        +'<span class="badge">'+esc(modeOf(e)||'?')+'</span>'
        +'<span class="badge">'+(e.protocol||'http')+'</span>'
        +(e.provider?'<span class="badge">auth: '+esc(e.provider)+'</span>':'<span class="badge authnone">'+esc(tr('ui.ports.authNoneBadge'))+'</span>')
        +'<span class="ok" style="font-size:10px">'+esc(tr('ui.ports.runningBadge'))+'</span>'
        +'<div class="spacer"></div>'
        +'<button class="btn btn-sm" data-st-detail="'+esc(e.name)+'">'+esc(tr('ui.ports.detail'))+'</button>'
        +'<button class="btn btn-sm btn-danger" data-st-stop="'+esc(e.name)+'">'+esc(tr('ui.ports.stop'))+'</button>'
        +'</div>';
    }).join('');
    html+='</div>';
  }
  if(!ports.length){
    // L-k empty-state guidance: point at the next step (start a local service)
    html+='<div class="empty"><div style="font-size:26px;margin-bottom:6px">🔍</div><p>'+esc(tr('ui.ports.none'))+'</p>'
      +'<p class="hint" style="margin-top:8px;line-height:1.8">'+esc(tr('ui.ports.noneGuide'))+'</p></div>';
  } else {
    html+=ports.map((s)=>{
      const open=state.expanded.has(s.port);
      const exs=exposeForPort(s.port);
      const urls=exs.flatMap((e)=>[(e.localUrl?{u:e.localUrl,l:tr('ui.ports.proxyLocal')+' '+esc(e.name),n:e.name}:null),(e.baseUrl?{u:e.baseUrl,l:tr('ui.ports.proxyDomain')+' '+esc(e.name),n:e.name}:null),(e.domainUrl?{u:e.domainUrl,l:tr('ui.ports.proxyDomain')+' '+esc(e.name),n:e.name}:null)].filter(Boolean));
      // Service identification: user label (human fact) > HTTP-probed title; the tooltip carries probe metadata
      const id=s.identity||{};
      const isHttp=id.protocol&&id.protocol!=='tcp';
      const idMeta=isHttp?[id.protocol+(id.status?' '+id.status:''),id.server].filter(Boolean).join(' · '):'';
      const tooltip=[(id.label&&id.title)?tr('ui.ports.detected')+': '+id.title:null,idMeta].filter(Boolean).join(' · ');
      // title/server come from the peer's response and are untrusted — escape the whole string before putting it in an HTML attribute
      const tooltipAttr=tooltip?' title="'+esc(tooltip)+'"':'';
      // favicon also comes from the peer — src must pass esc + a protocol allowlist (http/https/site-relative), preventing attribute escape
      const safeFav=typeof id.favicon==='string'&&(/^(https?:)?\/\//.test(id.favicon)||id.favicon.startsWith('/'))?id.favicon:null;
      const icon=safeFav?('<img class="svc-icon" src="'+esc(safeFav)+'" alt="" loading="lazy"'+tooltipAttr+'>'):"";
      const svcName=id.label||id.title;
      const titleLine=svcName?('<div class="svc-title"'+tooltipAttr+'>'+esc(svcName)+'</div>'):"";
      return '<div class="card" id="pc-'+s.port+'">'
        +'<div class="row" onclick="togglePort('+s.port+')" role="button" tabindex="0" aria-expanded="'+(open?'true':'false')+'" onkeydown="rowKey(event,'+s.port+')">'
        +'<span class="port">'+s.port+'</span>'
        +icon
        +'<div style="flex:1;min-width:0">'
        +titleLine
        +'<div'+(titleLine?' class="dim"':'')+' style="font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(s.cmdline||s.process||('pid '+s.pid))+'</div>'
        +'<div class="dim" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(tr('ui.ports.listenOn'))+' '+esc((s.addresses||[]).join(', '))+' · pid '+s.pid+'</div></div>'
        +(exs.some((e)=>e.running)?'<span class="badge ok">●</span>':'')
        +'<button class="btn btn-sm svc-rename" title="'+esc(tr('ui.ports.rename'))+'" onclick="event.stopPropagation();renameService('+s.port+')">✎</button>'
        +'<span class="dim">'+(open?'▾':'▸')+'</span></div>'
        +(open?expandPort(s,exs,urls):'')
        +'</div>';
    }).join('');
  }
  c.innerHTML=html;
  const dl=document.getElementById('allowDl');
  if(dl)dl.onchange=()=>{api('/api/settings',{method:'POST',body:{allowToolDownload:dl.checked}}).catch((e)=>toast(String(e),true));};
}
function expandPort(s,exs,urls){
  let h='<div class="expand">';
  // direct URLs
  const addrs=(s.addresses||[]);
  if(addrs.length){
    h+='<div class="section-label">'+esc(tr('ui.ports.direct'))+'</div>';
    h+=addrs.map((a)=>'<div class="url-row"><span class="lbl">'+(a==='127.0.0.1'||a==='::1'?'localhost':esc(a))+'</span><a href="http://'+fmtAddr(a)+':'+s.port+'/" target="_blank" rel="noopener">http://'+fmtAddr(a)+':'+s.port+'/</a></div>').join('');
  }
  // vhost URLs (proxy/both exposes)
  if(urls.length){
    h+='<div class="section-label">'+esc(tr('ui.ports.viaProxy'))+'</div>';
    h+=urls.map((x)=>'<div class="url-row"><span class="lbl">'+x.l+'</span><a href="'+esc(x.u)+'" target="_blank" rel="noopener">'+esc(x.u)+'</a></div>').join('');
  }
  // expose form
  h+='<div class="section-label">'+esc(tr('ui.ports.exposeTitle'))+'</div>'+exposeForm(s.port);
  // active exposes for this port
  if(exs.length){
    h+='<div class="section-label">'+esc(tr('ui.ports.thisPortExposes'))+'</div>';
    h+=exs.map((e)=>'<div class="row" style="padding:5px 0;cursor:default"><span class="badge">'+esc(modeOf(e)||'?')+'</span>'
      +(e.provider?'<span class="badge">'+esc(e.provider)+'</span>':'<span class="badge authnone">'+esc(tr('ui.ports.authNoneBadge'))+'</span>')
      +'<span class="'+(e.running?'ok':'dim')+'" style="font-size:10px">'+(e.running?'● '+esc(tr('ui.tunnelRunning')):esc(tr('ui.tunnelStopped')))+'</span>'
      +'<div class="spacer"></div>'
      +'<button class="btn btn-sm" data-st-detail="'+esc(e.name)+'">'+esc(tr('ui.ports.detail'))+'</button>'
      +'<button class="btn btn-sm btn-danger" data-st-stop="'+esc(e.name)+'">'+esc(tr('ui.ports.stop'))+'</button></div>').join('');
  }
  h+='</div>';
  return h;
}
function buildTunnelSelect(st, tunnelTypes, metas){
  const groupOf=(t)=>metas[t]&&metas[t].group==='vpn'?'vpn':'tunnel';
  const orderOf=(t)=>typeof metas[t]?.order==='number'?metas[t].order:100;
  const idx=new Map(tunnelTypes.map((t,i)=>[t,i]));
  const sortWithin=(a,b)=>{
    const oa=orderOf(a),ob=orderOf(b);if(oa!==ob)return oa-ob;
    const fa=metas[a]&&metas[a].favorite?1:0,fb=metas[b]&&metas[b].favorite?1:0;if(fa!==fb)return fb-fa;
    return (idx.get(a)??0)-(idx.get(b)??0);
  };
  const opt=(t)=>'<option value="'+esc(t)+'">'+esc(t+(metas[t]&&metas[t].favorite?' ★':''))+'</option>';
  const groups=Array.isArray(st.tunnelGroups)?st.tunnelGroups.slice().sort((a,b)=>(a.order??0)-(b.order??0)):[];
  let h='<select id="exp-tunnel"><option value="">'+esc(tr('ui.ports.selectHint'))+'</option>';
  if(!groups.length){
    h+=tunnelTypes.slice().sort(sortWithin).map(opt).join('')+'</select>';
    return h;
  }
  const buckets=new Map();
  for(const t of tunnelTypes){const g=groupOf(t);if(!buckets.has(g))buckets.set(g,[]);buckets.get(g).push(t);}
  const seen=new Set();
  for(const g of groups){
    seen.add(g.id);const list=buckets.get(g.id);
    if(!list||!list.length)continue;
    h+='<optgroup label="'+esc(g.label||g.id)+'">'+list.sort(sortWithin).map(opt).join('')+'</optgroup>';
  }
  for(const [gid,list] of buckets){
    if(seen.has(gid)||!list.length)continue;
    h+='<optgroup label="'+esc(gid)+'">'+list.sort(sortWithin).map(opt).join('')+'</optgroup>';
  }
  return h+'</select>';
}
function exposeForm(port){
  const st=state.status;if(!st)return '<div class="muted">'+esc(tr('ui.ports.loading'))+'</div>';
  const noneAllowed=!!st.allowAuthNone;
  const providerOpts=(noneAllowed?['none']:[]).concat(['ssh']).concat(st.providerOrder||[]);
  const tunnelTypes=Object.keys(st.tunnelSchemas||{}).filter((t)=>!(st.tunnelMetas&&st.tunnelMetas[t]&&st.tunnelMetas[t].dangerous));
  const metas=st.tunnelMetas||{};
  const sites=(st.sites||[]).map((x)=>x.name);
  const siteOpts=['default'].concat(sites.filter((x)=>x!=='default'));
  const defAuth=st.defaultProvider||'portal';
  // protocol/auth defaults persist to state (detect results are not reset by the 10s poll)
  const protoDef=state.protoDetect[port]||'auto';
  const authDef=state.authDefault||(protoDef==='tcp'?'ssh':defAuth);
  // sel: def===undefined → first entry is a placeholder (no default); otherwise def is selected
  const sel=(id,opts,def)=>'<select id="'+id+'">'+(def===undefined?'<option value="">'+esc(tr('ui.ports.selectHint'))+'</option>':'')+opts.map((o)=>'<option value="'+o.value+'"'+((def!==undefined&&o.value===def)?' selected':'')+'>'+esc(o.label||o.value)+'</option>').join('')+'</select>';
  const ov=(v)=>({value:v});
  // Order: protocol(auto detect) → mode(tunnel) → tunnel(no default) → auth(protocol-linked) → site → 2FA(two_factor)
  return '<div class="form-grid" style="margin-bottom:8px">'
    +fld('protocol','<div id="exp-protocol-wrap">'+sel('exp-protocol',[{value:'auto',label:tr('ui.ports.protoAuto')}].concat(['http','https','tcp'].map(ov)),protoDef)+'</div>')
    +fld('mode',sel('exp-mode',['tunnel','proxy','both','portmap','ipv6'].map(ov),'tunnel'))
    +fld('tunnel',buildTunnelSelect(st,tunnelTypes,metas))
    +'<div id="exp-ipv6-wrap" style="display:none">'
    +'<label>'+esc(tr('ui.ports.ipv6Address'))+' <span class="dim" style="font-weight:normal">('+esc(tr('ui.ports.ipv6Optional'))+')</span></label>'
    +'<select id="exp-ipv6-address" onchange="syncIpv6Manual()"><option value="auto">'+esc(tr('ui.ipv6.auto'))+'</option><option value="__manual">'+esc(tr('ui.ipv6.manual'))+'</option></select>'
    +'<input id="exp-ipv6-manual" placeholder="2001:db8::1" style="display:none;margin-top:4px">'
    +'<div class="hint" id="exp-ipv6-hint">'+esc(tr('ui.ports.ipv6Hint'))+'</div>'
    +'</div>'
    +fld('auth',sel('exp-provider',providerOpts.map((p)=>({value:p,label:p==='none'?'none (no auth)':p})),authDef))
    +fld('site',sel('exp-site',siteOpts.map(ov),'default'))
    +fld('policy',sel('exp-policy',['one_factor','two_factor'].map(ov),'two_factor'))
    +'</div>'
    +'<div id="exp-portmap-wrap" style="display:none;margin-top:8px">'
    +'<div class="section-label">'+esc(tr('ui.portmap.title'))+'</div>'
    +'<div class="hint" style="margin-bottom:6px">'+esc(tr('ui.portmap.hint'))+'</div>'
    +'<div class="form-grid">'
    +fld(tr('ui.portmap.method'),sel('exp-pm-method',[{value:'auto',label:'auto'},{value:'upnp',label:'UPnP'},{value:'pcp',label:'NAT-PMP/PCP'}],'auto'))
    +fld(tr('ui.portmap.gateway'),'<input id="exp-pm-gateway" placeholder="10.203.10.1">')
    +fld(tr('ui.portmap.externalPort'),'<input id="exp-pm-externalPort" type="number" min="1" max="65535" placeholder="'+esc(tr('ui.portmap.autoAssign'))+'">')
    +fld(tr('ui.portmap.leaseSeconds'),'<input id="exp-pm-leaseSeconds" type="number" min="0" placeholder="1800">')
    +'</div>'
    +'<div style="display:flex;gap:8px;align-items:center;margin-top:8px;flex-wrap:wrap">'
    +'<button class="btn btn-sm" id="exp-pm-probe" onclick="probeRouter()">'+esc(tr('ui.portmap.probe'))+'</button>'
    +'<span class="hint" id="exp-pm-hint" style="margin:0"></span>'
    +'</div></div>'
    +'<div id="exp-tunnel-params"></div>'
    +'<div id="exp-auth-params"></div>'
    +'<div style="display:flex;gap:8px;align-items:center;margin-top:8px">'
    +'<button class="btn btn-primary btn-sm" id="expBtn" onclick="doExpose('+port+')">'+esc(tr('ui.expose.doExpose'))+'</button>'
    +'<span class="dim" id="exp-hint" style="font-size:10px"></span>'
    +'</div>';
  function fld(label,inner){return '<div><label>'+label+'</label>'+inner+'</div>';}
}
function schemaFields(specs){
  if(!specs||!specs.length)return '';
  return '<div class="form-grid" style="margin-top:6px">'+specs.map((s)=>{
    const required=s.required?' *':'';
    const hint=s.description?'<div class="hint">'+esc(s.description)+'</div>':'';
    let input;
    if(s.fixed){
      // Fixed parameters (provider name/endpoints etc.): read-only echo, the value is submitted as-is
      input='<input type="text" data-k="'+esc(s.key)+'" value="'+esc(s.value||s.default||'')+'" disabled title="'+esc(tr('ui.ports.fixedHint'))+'" style="opacity:.75;cursor:not-allowed">';
    } else if(s.options&&s.options.length){
      input='<select data-k="'+esc(s.key)+'">'+s.options.map((o)=>'<option value="'+esc(o.value)+'">'+esc(o.label||o.value)+'</option>').join('')+'</select>';
    } else if(s.type==='password'){
      input='<input type="password" data-k="'+esc(s.key)+'" placeholder="'+esc(s.placeholder||'')+'">';
    } else if(s.type==='number'){
      input='<input type="number" data-k="'+esc(s.key)+'" placeholder="'+esc(s.placeholder||'')+'">';
    } else {
      input='<input data-k="'+esc(s.key)+'" placeholder="'+esc(s.placeholder||'')+'" value="'+esc(s.default||'')+'">';
    }
    return '<div><label>'+esc(s.label||s.key)+required+(s.fixed?' 🔒':'')+'</label>'+input+hint+'</div>';
  }).join('')+'</div>';
}
// exposed globals used by inline onclick
window.rowKey=(e,p)=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();togglePort(p);}};
window.togglePort=(p)=>{if(state.expanded.has(p))state.expanded.delete(p);else state.expanded.add(p);state._exposePort=p;renderTab();setTimeout(afterExposeFormMount,0);};
// Service rename (L-i modal): prefills the current label; "Clear" and "Save" are separate (empty = clear semantics)
window.renameService=(port)=>{
  const cur=((((state.live||{}).ports)||[]).find((p)=>p.port===port)||{}).identity?.label||'';
  openModal('<h3>'+esc(tr('ui.ports.rename'))+' · <span class="mono">'+port+'</span></h3>'
    +'<input id="rn-label" value="'+esc(cur)+'" placeholder="'+esc(tr('ui.ports.renamePlaceholder'))+'" style="width:100%">'
    +'<div class="hint" style="margin-top:4px">'+esc(tr('ui.ports.renameHint'))+'</div>'
    +'<div class="actions" style="margin-top:12px"><div class="spacer"></div>'
    +'<button class="btn btn-danger" onclick="renameLabelDo('+port+',true)">'+esc(tr('ui.ports.renameClear'))+'</button>'
    +'<button class="btn btn-primary" onclick="renameLabelDo('+port+',false)">'+esc(tr('ui.ports.renameSave'))+'</button></div>');
};
window.renameLabelDo=async(port,clear)=>{
  const v=clear?'':document.getElementById('rn-label').value.trim();
  try{await api('/api/port-label',{method:'POST',body:{port,label:v}});closeModal();toast(tr('ui.ports.renamed'));await loadLive();}catch(e){toast(String(e),true);}
};
window.stopExpose=async(name)=>{
  confirmDlg(tr('ui.ports.stopConfirm',{name}),tr('ui.ports.stopHint'),tr('ui.ports.stop'),async()=>{
    try{await api('/api/expose-stop',{method:'POST',body:{name}});toast(tr('ui.ports.stopped'));await loadLive();}catch(e){toast(String(e),true);}
  });
};
window.showExposeDetail=async(name)=>{
  try{
    const e=(state.live&&state.live.exposes||[]).find((x)=>x.name===name)||{name};
    let logs='';
    if(e.accessLog){
      try{const d=await api('/api/logs?name='+encodeURIComponent(name));logs='<div class="section-label">'+esc(tr('ui.ports.accessLog'))+'</div><pre class="log">'+esc(d.access||'(empty)')+'</pre><div class="section-label">'+esc(tr('ui.ports.errorLog'))+'</div><pre class="log" style="color:var(--danger)">'+esc(d.error||'(empty)')+'</pre>';}catch(err){logs='<div class="muted">'+(err.message||'')+'</div>';}
      // log files (M2): list *.log under the expose's nginx logs dir
      try{
        const lf=await api('/api/logs-list?name='+encodeURIComponent(name));
        if(lf.files&&lf.files.length){
          logs+='<div class="section-label">'+esc(tr('ui.ports.logFiles'))+'</div>'
            +lf.files.map((f)=>'<div class="row" style="padding:3px 0;cursor:default"><span class="mono" style="font-size:10px;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis">'+esc(f.name)+'</span>'
            +'<span class="dim" style="font-size:10px">'+(f.size>=1048576?(f.size/1048576).toFixed(1)+' MB':f.size>=1024?(f.size/1024).toFixed(1)+' KB':f.size+' B')+'</span>'
            +'<button class="btn btn-sm" data-logfile="'+esc(f.path)+'">'+esc(tr('ui.ports.view'))+'</button></div>').join('');
        }
      }catch(err){/* logs-list best-effort */}
    }
    const links=[e.url,e.localUrl,e.baseUrl,e.domainUrl,e.loginUrl].filter(Boolean);
    // L-c: portmap / ipv6 details (data carried by the record, display only)
    const pm=e.portmap&&modeOf(e)==='portmap'?e.portmap:null;
    const ip6=e.ipv6&&modeOf(e)==='ipv6'?e.ipv6:null;
    openModal('<h3>'+esc(e.name)+' · <span class="mono">127.0.0.1:'+e.port+'</span></h3>'
      +kv(tr('ui.detail.k.mode'),modeOf(e)||'')
      +kv(tr('ui.detail.k.provider'),e.provider||'<span class="bad">'+esc(tr('ui.ports.authNoneBadge'))+'</span>')
      +kv(tr('ui.detail.k.tunnel'),e.tunnelType||'—')+kv(tr('ui.detail.k.site'),e.site||'default')+kv(tr('ui.detail.k.protocol'),e.protocol||'http')
      +kv(tr('ui.detail.k.started'),e.startedAt?new Date(e.startedAt).toLocaleString():'—')
      +(pm?kv(tr('ui.detail.portmap'),'<span class="mono">'+esc(fmtAddr(pm.externalIp)+':'+pm.externalPort)+'</span> <span class="badge">'+esc(pm.backend)+'</span>')
        +kv(tr('ui.detail.leaseLeft'),leaseLeft(e))
        +kv(tr('ui.portmap.gateway'),esc(pm.gateway||'—')):'')
      +(ip6?kv(tr('ui.detail.ipv6Entry'),'<span class="mono">['+esc(ip6.address)+']:'+ip6.transportPort+'</span>')
        +kv(tr('ui.detail.ipv6Candidates'),esc((ip6.addresses||[]).map(fmtAddr).join(', ')||'—')):'')
      +(e.params&&Object.keys(e.params).length?kv(tr('ui.detail.k.params'),'<div class="mono">'+Object.entries(e.params).map(([k,v])=>esc(k)+': '+esc(v)).join('<br>')+'</div>'):'')
      +(links.length?kv(tr('ui.detail.k.urls'),links.map((u)=>'<div class="url-row"><a href="'+esc(u)+'" target="_blank" rel="noopener">'+esc(u)+'</a></div>').join('')):'')
      +((e.phoneAccess&&e.phoneAccess.setupUrl)
        ?kv(tr('ui.ports.phoneAccessPhoneUrl'),'<div class="url-row"><a href="'+esc(e.phoneAccess.phoneUrl)+'" target="_blank" rel="noopener">'+esc(e.phoneAccess.phoneUrl)+'</a></div>')
          +kv(tr('ui.ports.phoneAccessSetupUrl'),'<div class="url-row"><a href="'+esc(e.phoneAccess.setupUrl)+'" target="_blank" rel="noopener">'+esc(e.phoneAccess.setupUrl)+'</a></div>')
        :'')
      +logs
      +'<div class="actions" style="margin-top:12px"><div class="spacer"></div>'
      +'<button class="btn btn-danger" data-st-stop="'+esc(e.name)+'">'+esc(tr('ui.ports.stop'))+'</button>'
      +'<button class="btn" onclick="closeModal()">'+esc(tr('ui.close'))+'</button></div>');
  }catch(err){toast(String(err),true);}
}
// portmap lease remaining (leaseSeconds - elapsed; without startedAt show the full amount)
function leaseLeft(e){
  const total=e.portmap&&e.portmap.leaseSeconds;
  if(!total)return '—';
  const left=e.startedAt?Math.max(0,total-Math.floor((Date.now()-e.startedAt)/1000)):total;
  const h=Math.floor(left/3600),m=Math.floor((left%3600)/60);
  return h>0?(h+'h '+m+'m'):(m>0?(m+'m'):(left+'s'));
};
function kv(k,v){return '<div class="kv"><span class="k">'+esc(k)+'</span><span class="v">'+v+'</span></div>';}
window.showLogFile=async(path)=>{
  try{
    const d=await api('/api/logs?path='+encodeURIComponent(path));
    openModal('<h3>'+esc(path.split('/').pop())+'</h3><pre class="log" style="max-height:60vh">'+esc(d.access||'(empty)')+'</pre><div class="actions" style="margin-top:10px"><div class="spacer"></div><button class="btn" onclick="closeModal()">'+esc(tr('ui.close'))+'</button></div>');
  }catch(err){toast(String(err),true);}
};
let authManual=false; // the user changed auth manually → protocol linking no longer overrides it
function afterExposeFormMount(){refreshTunnelParams();renderAuthParams();syncProviderFields();syncModeFields();detectPortProtocol(state._exposePort||0);loadPresets();}
// mode linking: tunnel/both show the tunnel selector; ipv6 shows the candidate dropdown (lazy-loaded); portmap shows the router mapping parameters
function syncModeFields(){
  const sel=document.getElementById('exp-mode');if(!sel)return;
  const mode=sel.value;
  const tunnelWrap=document.getElementById('exp-tunnel')&&document.getElementById('exp-tunnel').closest('div');
  const ipv6Wrap=document.getElementById('exp-ipv6-wrap');
  const pmWrap=document.getElementById('exp-portmap-wrap');
  if(tunnelWrap)tunnelWrap.style.display=(mode==='tunnel'||mode==='both')?'':'none';
  if(ipv6Wrap){ipv6Wrap.style.display=(mode==='ipv6')?'':'none';if(mode==='ipv6')loadIpv6Candidates();}
  if(pmWrap)pmWrap.style.display=(mode==='portmap')?'':'none';
  // tunnel-param area: cleared when the mode is not tunnel/both
  if(mode!=='tunnel'&&mode!=='both'){const el=document.getElementById('exp-tunnel-params');if(el)el.innerHTML='';}
}
// ── portmap router probe (L-a): toast with the result + form hint (CGNAT → suggest tunnel/ipv6) ──
window.probeRouter=async()=>{
  const btn=document.getElementById('exp-pm-probe');const hint=document.getElementById('exp-pm-hint');
  if(btn){btn.disabled=true;btn.textContent='…';}
  if(hint){hint.textContent=tr('ui.portmap.probing');hint.style.color='';}
  const gwEl=document.getElementById('exp-pm-gateway');
  try{
    const q=gwEl&&gwEl.value.trim()?('?gateway='+encodeURIComponent(gwEl.value.trim())):'';
    const r=await api('/api/portmap-probe'+q);
    const v=portmapProbeView(r);
    const msg=tr(v.key);
    if(hint){hint.textContent=msg;hint.style.color=v.bad?'var(--danger)':'';}
    toast(msg);
  }catch(e){
    const m=tr('ui.portmap.probeFail',{error:String(e.message||e)});
    if(hint){hint.textContent=m;hint.style.color='var(--danger)';}
    toast(m,true);
  }finally{if(btn){btn.disabled=false;btn.textContent=tr('ui.portmap.probe');}}
};
// ── IPv6 candidate addresses (L-b): /api/ipv6-addresses lazy load → select (auto first + candidates + manual entry) ──
window.loadIpv6Candidates=async(force)=>{
  if(state.ipv6Cands&&!force)return;
  try{state.ipv6Cands=await api('/api/ipv6-addresses');}
  catch(e){state.ipv6Cands={addresses:[],public:[],error:String(e.message||e)};}
  fillIpv6Select();
};
function fillIpv6Select(){
  const sel=document.getElementById('exp-ipv6-address');if(!sel)return;
  const d=state.ipv6Cands||{addresses:[],public:[]};
  const cur=sel.value;
  const row=(a)=>{
    const isPublic=(d.public||[]).indexOf(a.address)>=0;
    return '<option value="'+esc(a.address)+'">'+esc(fmtAddr(a.address)+' ('+a.iface+(a.scope==='global'?'':', '+a.scope)+(isPublic?', '+tr('ui.ipv6.public'):'')+')')+'</option>';
  };
  const globals=(d.addresses||[]).filter((a)=>a.scope==='global');
  const others=(d.addresses||[]).filter((a)=>a.scope!=='global');
  sel.innerHTML='<option value="auto">'+esc(tr('ui.ipv6.auto'))+'</option>'
    +globals.map(row).join('')+others.map(row).join('')
    +'<option value="__manual">'+esc(tr('ui.ipv6.manual'))+'</option>';
  if(cur)sel.value=cur;
  const hint=document.getElementById('exp-ipv6-hint');
  if(hint)hint.textContent=d.error?tr('ui.ipv6.loadFail',{error:d.error}):tr('ui.ports.ipv6Hint');
  syncIpv6Manual();
}
window.syncIpv6Manual=()=>{
  const sel=document.getElementById('exp-ipv6-address');const mi=document.getElementById('exp-ipv6-manual');
  if(!sel||!mi)return;
  mi.style.display=(sel.value==='__manual')?'':'none';
  if(sel.value==='__manual')mi.focus();
};
// provider=ssh: hide protocol (port-forward); auth change → render auth params group
function syncProviderFields(){
  const sel=document.getElementById('exp-provider');if(!sel)return;
  const protoWrap=document.getElementById('exp-protocol-wrap');
  const proto=document.getElementById('exp-protocol');
  const hint=document.getElementById('exp-hint');
  const v=sel.value;
  const ssh=v==='ssh';
  if(protoWrap)protoWrap.style.display=ssh?'none':'';
  if(proto&&ssh)proto.value='tcp';
  renderAuthParams();
  if(hint)hint.textContent=ssh?tr('ui.ports.sshHint'):(v==='token'?tr('ui.ports.tokenHint'):'');
}
// auth default follows the protocol: tcp → ssh; http/https/auto → defaultProvider(portal)
function syncAuthDefault(){
  const prov=document.getElementById('exp-provider');if(!prov||authManual)return;
  const proto=document.getElementById('exp-protocol').value;
  state.authDefault=(proto==='tcp')?'ssh':((state.status&&state.status.defaultProvider)||'portal');
  prov.value=state.authDefault;
  renderAuthParams();
}
window.detectPortProtocol=async(port)=>{
  if(!port)return;
  try{
    const d=await api('/api/port-detect?port='+port);
    if(d&&d.protocol){
      state.protoDetect[port]=d.protocol;
      state.authDefault=(d.protocol==='tcp')?'ssh':((state.status&&state.status.defaultProvider)||'portal');
      const sel=document.getElementById('exp-protocol');
      if(sel){
        sel.value=d.protocol;
        const opt=[...sel.options].find((o)=>o.value===d.protocol);
        if(opt)opt.textContent=d.protocol+' (auto)';
      }
      syncAuthDefault();
    }
  }catch(e){/* keep auto */}
};
window.doExpose=async(port)=>{
  const st=state.status;
  const provider=document.getElementById('exp-provider').value;
  const ssh=provider==='ssh';
  const protocol=ssh?'tcp':document.getElementById('exp-protocol').value;
  const mode=document.getElementById('exp-mode').value;
  const needsTunnel=(mode==='tunnel'||mode==='both');
  const tunnel=needsTunnel?document.getElementById('exp-tunnel').value:'';
  // Required-field check: only tunnel/both need a tunnel; protocol defaults to auto → not sent, the library detects
  const req=(v,n)=>{if(!v){toast(esc(n)+' '+tr('ui.ports.fieldRequired'),true);return false;}return true;};
  if(needsTunnel&&!req(tunnel,'tunnel'))return;
  const body={
    port, mode,
    provider:provider==='none'||provider==='ssh'?undefined:provider,
    auth:provider==='none'?false:true,
    site:document.getElementById('exp-site').value||'default',
    // protocol 'auto' → not sent; the library's detectProtocol decides
    ...(protocol&&protocol!=='auto'?{protocol}:{}),
    policy:document.getElementById('exp-policy').value||undefined,
  };
  if(needsTunnel)body.tunnel=tunnel;
  // ipv6 mode: entry address (select a candidate / __manual typing / auto = auto-detect)
  if(mode==='ipv6'){
    const sel6=document.getElementById('exp-ipv6-address');
    const v=sel6?sel6.value:'auto';
    let addr='';
    if(v==='__manual'){const mi=document.getElementById('exp-ipv6-manual');addr=mi?mi.value.trim():'';}
    else if(v&&v!=='auto')addr=v;
    if(addr)body.ipv6={address:addr};
  }
  // portmap mode: router mapping parameters (empty values are not sent, library defaults apply)
  if(mode==='portmap'){
    const pm={};
    const m=document.getElementById('exp-pm-method');if(m&&m.value&&m.value!=='auto')pm.method=m.value;
    const gw=document.getElementById('exp-pm-gateway');if(gw&&gw.value.trim())pm.gateway=gw.value.trim();
    const ep=document.getElementById('exp-pm-externalPort');if(ep&&ep.value)pm.externalPort=Number(ep.value);
    const ls=document.getElementById('exp-pm-leaseSeconds');if(ls&&ls.value)pm.leaseSeconds=Number(ls.value);
    if(Object.keys(pm).length)body.portmap=pm;
  }
  if(ssh)body.provider='ssh';
  if(needsTunnel&&protocol==='tcp'){const tcp=(st.tunnelTcpSupport||[]);if(tcp.length&&!tcp.includes(tunnel)){toast(tr('ui.ports.tcpNotSupport'),true);return;}}
  // tunnel / auth parameter groups
  const read=(root)=>{const o={};document.querySelectorAll(root+' [data-k]').forEach((el)=>{const v=el.value;if(v!=='')o[el.dataset.k]=el.type==='number'?Number(v):v;});return o;};
  // TODO-2: with a preset selected, fields left empty use the stored value (sensitive fields are not echoed; plaintext is merged on submit)
  const mergePreset=async(kind,cur)=>{const n=kind==='tunnel'?state._tunnelPresetName:state._authPresetName;if(!n)return cur;const type=document.getElementById(kind==='tunnel'?'exp-tunnel':'exp-provider').value;try{const d=await api('/api/presets?kind='+kind+'&type='+encodeURIComponent(type)+'&name='+encodeURIComponent(n));if(d&&d.params){const out={...cur};for(const[k,v]of Object.entries(d.params)){if(!(k in out))out[k]=v;}return out;}}catch(e){}return cur;};
  const tp=needsTunnel?await mergePreset('tunnel',read('#exp-tunnel-params')):{};
  if(Object.keys(tp).length)body.tunnelParams=tp;
  const pp=await mergePreset('auth',read('#exp-auth-params'));
  if(Object.keys(pp).length)body.providerParams=pp;
  const hint=document.getElementById('exp-hint');if(hint)hint.textContent=tr('ui.ports.exposing');
  try{
    const r=await api('/api/expose',{method:'POST',body});
    const urls=[r.url,r.localUrl,r.baseUrl,r.domainUrl].filter(Boolean);
    const pa=r.phoneAccess&&r.phoneAccess.setupUrl?r.phoneAccess:null;
    if(urls.length||pa){
      openModal('<h3>'+esc(tr(urls.length?'ui.ports.exposeDone':'ui.ports.phoneAccessDone'))+'</h3>'
        +urls.map((u)=>'<div class="url-row" style="margin:6px 0"><a href="'+esc(u)+'" target="_blank" rel="noopener">'+esc(u)+'</a></div>').join('')
        +(pa?('<div class="muted" style="margin:6px 0">'+esc(tr('ui.ports.phoneAccessHint'))+'</div>'
          +kv(tr('ui.ports.phoneAccessPhoneUrl'),'<div class="url-row"><a href="'+esc(pa.phoneUrl)+'" target="_blank" rel="noopener">'+esc(pa.phoneUrl)+'</a></div>')
          +kv(tr('ui.ports.phoneAccessSetupUrl'),'<div class="url-row"><a href="'+esc(pa.setupUrl)+'" target="_blank" rel="noopener">'+esc(pa.setupUrl)+'</a></div>')):'')
        +'<div class="actions" style="margin-top:12px"><div class="spacer"></div>'
        +'<button class="btn" onclick="closeModal()">'+esc(tr('ui.close'))+'</button></div>');
    } else if(r.error){toast(r.error,true);}
    await loadLive();
  }catch(e){toast(String(e),true);if(hint)hint.textContent='';}
};
// tunnel-param schema render on tunnel change
window.refreshTunnelParams=()=>{
  const st=state.status;if(!st)return;
  const t=document.getElementById('exp-tunnel')?document.getElementById('exp-tunnel').value:'';
  const el=document.getElementById('exp-tunnel-params');
  const specs=(st.tunnelSchemas&&st.tunnelSchemas[t])||[];
  el.innerHTML=(specs.length?('<div class="section-label">'+esc(tr('ui.ports.tunnelParams'))+'</div>'+schemaFields(specs)):'')
    +presetBar('tunnel',t);
  state._tunnelPresetName=null;
};
window.renderAuthParams=()=>{
  const st=state.status;if(!st)return;
  const p=document.getElementById('exp-provider')?document.getElementById('exp-provider').value:'';
  const el=document.getElementById('exp-auth-params');
  if(!p||p==='none'||p==='ssh'){el.innerHTML='';state._authPresetName=null;return;}
  const specs=(st.authProviderSchemas&&st.authProviderSchemas[p])||[];
  el.innerHTML=(specs.length?('<div class="section-label">'+esc(tr('ui.ports.authParams'))+'</div>'+schemaFields(specs)):'')
    +presetBar('auth',p);
  state._authPresetName=null;
};
function presetSummary(params){
  const plain=Object.entries(params||{}).filter(([k])=>!/token|secret|password|key/i.test(k)).map(([k,v])=>k+'='+v).join(', ');
  const sec=Object.keys(params||{}).filter((k)=>/token|secret|password|key/i.test(k)).length;
  return plain+(sec?(plain?' · ':'')+sec+' 🔒':'');
}
// ── Presets (TODO-2): parameter preset bar (select/save-as/edit/delete) ─────────────
function presetBar(kind,type){
  if(!type)return '';
  const presets=(state.presets&&state.presets[kind+'Presets']&&state.presets[kind+'Presets'][type])||[];
  return '<div style="display:flex;gap:6px;align-items:center;margin-top:8px;flex-wrap:wrap">'
    +'<select id="pre-'+kind+'" style="max-width:220px" onchange="applyPreset(\''+kind+'\',\''+esc(type)+'\')">'
    +'<option value="">'+esc(tr('ui.ports.presetUse'))+'</option>'
    +presets.map((p)=>'<option value="'+esc(p.name)+'">'+esc(p.name+' — '+presetSummary(p.params))+'</option>').join('')
    +'</select>'
    +'<button class="btn btn-sm" onclick="savePresetAs(\''+kind+'\',\''+esc(type)+'\')">'+esc(tr('ui.ports.presetSave'))+'</button>'
    +(presets.length?'<button class="btn btn-sm btn-danger" onclick="delPreset(\''+kind+'\',\''+esc(type)+'\')">'+esc(tr('ui.ports.presetDel'))+'</button>':'')
    +'</div>';
}
window.applyPreset=async(kind,type)=>{
  const name=document.getElementById('pre-'+kind).value;
  if(!name){if(kind==='tunnel')state._tunnelPresetName=null;else state._authPresetName=null;return;}
  try{
    const d=await api('/api/presets?kind='+kind+'&type='+encodeURIComponent(type)+'&name='+encodeURIComponent(name));
    if(!d||d.error){toast((d&&d.error)||tr('ui.ports.presetLoadFailed'),true);return;}
    // Non-sensitive fields are filled in; sensitive fields stay empty with a placeholder hinting the stored value is used
    const root=kind==='tunnel'?'exp-tunnel-params':'exp-auth-params';
    document.querySelectorAll('#'+root+' [data-k]').forEach((el)=>{
      const k=el.dataset.k;
      if(k in d.params){ if(!/token|secret|password|key/i.test(k)){el.value=d.params[k];} else {el.value='';el.placeholder=tr('ui.ports.presetSensitiveHint');} }
    });
    if(kind==='tunnel')state._tunnelPresetName=name;else state._authPresetName=name;
    toast(tr('ui.ports.presetApplied'));
  }catch(e){toast(String(e),true);}
};
window.savePresetAs=async(kind,type)=>{
  const name=prompt(tr('ui.ports.presetNamePrompt'));
  if(!name)return;
  const root=kind==='tunnel'?'exp-tunnel-params':'exp-auth-params';
  const params={};
  document.querySelectorAll('#'+root+' [data-k]').forEach((el)=>{const v=el.value;if(v!=='')params[el.dataset.k]=el.type==='number'?Number(v):v;});
  if(!Object.keys(params).length){toast(tr('ui.ports.presetEmpty'),true);return;}
  try{
    await api('/api/presets',{method:'POST',body:{action:'save',kind,type,name,params}});
    await loadPresets();
    if(kind==='tunnel')refreshTunnelParams();else renderAuthParams();
    toast(tr('ui.ports.presetSaved'));
  }catch(e){toast(String(e),true);}
};
window.delPreset=async(kind,type)=>{
  const name=document.getElementById('pre-'+kind).value;
  if(!name){toast(tr('ui.ports.presetPick'),true);return;}
  confirmDlg(tr('ui.ports.presetDel'),esc(name),tr('ui.ports.presetDel'),async()=>{
    try{await api('/api/presets',{method:'POST',body:{action:'remove',kind,type,name}});await loadPresets();if(kind==='tunnel')refreshTunnelParams();else renderAuthParams();toast(tr('ui.ports.presetDeleted'));}catch(e){toast(String(e),true);}
  });
};
window.loadPresets=async()=>{
  try{
    const t=await api('/api/presets?kind=tunnel');
    const a=await api('/api/presets?kind=auth');
    const byT={};(t.presets||[]).forEach((p)=>{byT[p.type]=byT[p.type]||[];byT[p.type].push(p);});
    const byA={};(a.presets||[]).forEach((p)=>{byA[p.type]=byA[p.type]||[];byA[p.type].push(p);});
    state.presets={tunnelPresets:byT,authPresets:byA};
  }catch(e){/* best-effort */}
};
document.addEventListener('change',(e)=>{
  // Expose-row buttons use data attributes + event delegation (quotes in name/path never enter the onclick JS context)
document.addEventListener('click',(ev)=>{
  const el=ev.target instanceof Element?ev.target.closest('[data-st-detail],[data-st-stop],[data-logfile]'):null;
  if(!el)return;
  if(el.dataset.stDetail!==undefined)showExposeDetail(el.dataset.stDetail);
  else if(el.dataset.stStop!==undefined)stopExpose(el.dataset.stStop);
  else if(el.dataset.logfile!==undefined)showLogFile(el.dataset.logfile);
});
// Delegated listeners (element-level bindings are lost when the 10s poll re-renders — the exp-mode linking broke because of this)
  if(e.target&&e.target.id==='exp-tunnel')refreshTunnelParams();
  if(e.target&&e.target.id==='exp-provider'){authManual=true;syncProviderFields();}
  if(e.target&&e.target.id==='exp-protocol')syncAuthDefault();
  if(e.target&&e.target.id==='exp-mode')syncModeFields();
});
