'use strict'
const $ = s => document.querySelector(s)
const pages = ['网络总览','签约用户','在线 UE','接入基站','告警中心','网元性能','DNN / APN 地址池','操作日志','核心网配置','登录用户','短信']
const paths = {
 grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 people:'M16 21v-2a6 5 0 0 0-6-5H8a6 5 0 0 0-6 5v2 M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M17 4q6 3 0 7 M18 15q4 1 4 6',
 ue:'M7 2h10q2 0 2 2v16q0 2-2 2H7q-2 0-2-2V4q0-2 2-2z M11 18h2 M10 5h4',
 tower:'M12 8L7 22M12 8l5 14M9 17h6M8 5q-3 3 0 6 M16 5q3 3 0 6 M5 2q-6 6 0 12 M19 2q6 6 0 12',
 bell:'M18 9a6 6 0 0 0-12 0q0 6-3 8h18q-3-2-3-8M10 21h4M12 2v1',
 logout:'M10 3H4v18h6M9 12h13M17 7l5 5-5 5', refresh:'M21 4v6h-6M3 20v-6h6M21 10A9 9 0 0 0 4 7M3 14a9 9 0 0 0 17 3',
 menu:'M3 5h18M3 12h18M3 19h18', plus:'M12 4v16M4 12h16',close:'M5 5l14 14M5 19L19 5'
}
const icon = k => '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[k]+'"/></svg>'
Object.assign(paths,{
 pulse:'M2 12h5l3-9 4 18 3-9h5',
 network:'M8 2h8v6H8z M12 8v5M5 16v-3h14v3M2 16h6v6H2zM16 16h6v6h-6z',
 log:'M5 3h14v18H5zM9 8h6M9 12h6M9 16h4',
 download:'M12 3v12M7 10l5 5 5-5M4 15v6h16v-6',
 sliders:'M3 6h5m4 0h9M3 18h10m4 0h4M8 4h4v4H8zM13 16h4v4h-4z',
 users:'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M22 21v-2a4 4 0 0 0-3-3.87 M16 3.13a4 4 0 0 1 0 7.75',
 sms:'M4 5h16v11H8l-4 4z'
})
const icons=['grid','people','ue','tower','bell','pulse','network','log','sliders','users','sms']
let audit=[],exportRows=null,scope=null,webUsers=[],smsRows=[],forcedPassword=false
let account={user:'',role:''}
const isAdmin=()=>account.role==='admin'

const esc = v => String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const badge = (text,color='') => `<span class="badge ${color}">${esc(text)}</span>`
const clock = t => new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false})
const date = t => new Date(t*1000).toLocaleString('zh-CN',{hour12:false})
function rate(n){
 if(n==null)return '—'
 const v=n*8
 return v>=1e9?(v/1e9).toFixed(2)+' Gbps':v>=1e6?(v/1e6).toFixed(2)+' Mbps':v>=1000?(v/1000).toFixed(1)+' Kbps':v+' bps'
}
let page=0, state, subscribers=[], coreConfig=null, signed=false, generation=0, cursor=0, span=60, timer
let configTab='ntn5gc', statusRat='', rateRat=''
const RAT_TABS=[
 {id:'ntn5gc',title:'NTN 5GC'},
 {id:'tn5gc',title:'TN 5GC'},
 {id:'lte',title:'LTE EPC'},
 {id:'iot',title:'IoT EPC'}
]
const ratTitle=id=>(RAT_TABS.find(r=>r.id===id)||{}).title||'未分类'
function ueRat(s,imsi){
 const meta=s.ue_meta?.[imsi]||{}
 if(meta.rat)return meta.rat
 const mode=meta.mode||'', apn=String(meta.apn||'').toLowerCase()
 if(mode==='NR'||mode==='VoNR'||mode==='5G')return 'ntn5gc'
 if(mode==='CP'||mode==='Non-IP'||apn.includes('iot')||apn.startsWith('nb'))return 'iot'
 return 'lte'
}
const ratOptions=(value,all='全部制式')=>`<option value="">${all}</option>`+RAT_TABS.map(r=>`<option value="${r.id}"${r.id===value?' selected':''}>${r.title}</option>`).join('')
const limit=15
document.querySelectorAll('.brand').forEach(b=>b.innerHTML='<img src="/assets/tienchu_logo.ico" alt="">TIENCHU CORE')
const isGnb=id=>String(id||'').startsWith('n')
const ranKind=id=>isGnb(id)?'gNB':'eNB'
const ranLabel=id=>id?`${ranKind(id)} ${id}`:''
for(const id of ['menu','bell','logout','refresh']) $('#'+id).innerHTML=icon(id)+(id==='refresh'?'刷新':'')
const groups=[['运行监控',0,5],['用户管理',1,10],['网络资源',8,2,3,6],['运维管理',4,7,9]]
function renderNav(){
 const visible=groups.map(([title,...ids])=>[title,...ids.filter(i=>i!==9||isAdmin())]).filter(item=>item.length>1)
 $('nav').innerHTML=visible.map(([title,...ids])=>`<small>${title}</small>`+ids.map(i=>`<button data-page="${i}">${icon(icons[i])}${pages[i]}${i===4?'<span id="alarmCount" hidden></span>':''}</button>`).join('')).join('')
}
renderNav()
function toast(msg){
 clearTimeout(timer)
 $('#toast').textContent=msg
 $('#toast').hidden=false
 timer=setTimeout(()=>$('#toast').hidden=true,3000)
}
function showLogin(){
 signed=false
 forcedPassword=false
 account={user:'',role:''}
 generation++
 $('dialog').close()
 $('#shell').hidden=true
 $('#login').hidden=false
 $('#content').innerHTML=$('#toolbar').innerHTML=$('#editor').innerHTML=''
 state=null
 subscribers=[]
 audit=[]
 webUsers=[]
 smsRows=[]
 exportRows=null
 scope=null
}
async function api(path,data){
 const res=await fetch('/api/'+path,data?{method:'POST',headers:{'Content-Type':'application/json','X-EPC':'1'},body:JSON.stringify(data)}:{})
 const result=await res.json()
 if(res.status===401 && signed)showLogin()
 if(!res.ok)throw Error(result)
 return result
}
$('#signin').onsubmit=async e=>{
 e.preventDefault()
 try{
  await api('login',Object.fromEntries(new FormData(e.target)))
  e.target.reset()
  $('#signin .error').textContent=''
  await enter()
 }catch(err){$('#signin .error').textContent=err.message}
}
async function enter(){
 const session=await api('session')
 if(!session.signed)return showLogin()
 signed=true
 account={user:session.user,role:session.role}
 $('#who').textContent=session.user
 $('#avatar').textContent=(session.user||'A').slice(0,1).toUpperCase()
 $('#login').hidden=true
 $('#shell').hidden=false
 renderNav()
 if(session.must_change){
  passwordForm(true)
  return
 }
 navigate(0)
}
function navigate(i,context=null){
 scope=context
 exportRows=null
 page=i
 cursor=0
 $('aside').classList.remove('open')
 document.querySelectorAll('nav button').forEach((b)=>b.classList.toggle('active',Number(b.dataset.page)===i))
 $('#crumb').textContent='核心网管理  /  '+pages[i]
 $('main h1').textContent=pages[i]
 const filters=[[],['动态','静态','已启用','已停用'],['NTN 5GC','TN 5GC','LTE EPC','IoT EPC','Connected','Idle','PSM','NR','VoNR','VoLTE','CP','UP','Non-IP'],['gNB','eNB'],['活动','已恢复','未确认'],[],['动态','静态','使用中','已预留','异常'],['成功','失败'],[],['管理员','普通用户','已启用','已停用'],['已投递','待投递','失败']][i]
 const hint=['','名称、IMSI、MSISDN、IP、DNN/APN、TAC','IMSI、IP、DNN/APN、TAC、基站 ID','基站名称、ID、TAC、gNB/eNB','告警内容、级别','','地址、IMSI、名称、DNN/APN','操作或对象','','账号或权限','IMSI、号码、内容、状态'][i]
 const actions={1:['add','plus','新增用户'],4:['limits','sliders','告警阈值'],9:['user_add','plus','注册用户'],10:['sms_send','plus','下发短信']}
 const action=isAdmin()?actions[i]:null
 $('#toolbar').innerHTML=hint?`<div class="toolbar">
  <input id="query" placeholder="搜索${hint}" aria-label="搜索${hint}">
  ${filters.length?'<select id="filter" aria-label="筛选"><option value="">全部'+(i===1?'签约筛选':i===2?'制式/状态':i===3?'基站类型':'筛选')+'</option>'+filters.map(f=>'<option>'+f+'</option>').join('')+'</select>':''}
  ${scope?`<button data-action="clear">${esc(scope.label)} ×</button>`:''}
  <div class="spacer"></div>
  <button data-action="export">${icon('download')}导出 CSV</button>
  ${action?`<button class="primary" data-action="${action[0]}" disabled>${icon(action[1])}${action[2]}</button>`:''}
 </div>`:''
 $('#content').innerHTML='<div class="empty">正在加载…</div>'
 $('#notice').hidden=true
 $('#toolbar').oninput=()=>{cursor=0;if(state&&exportRows)render()}
 refresh(true)
}
async function refresh(full=false){
 if(!signed)return
 const request=++generation
 try{
  if(page===8&&!full&&$('#coreForm')){
   const next=await api('state')
   if(request!==generation)return
   state=next
   updateTopBar(state)
   return
  }
  const [next,rows,logs,core,accounts,sms]=await Promise.all([api('state'),
    (page===6||page===1)?api('subscribers'):null,page===7?api('audit'):null,page===8?api('config'):null,page===9?api('users'):null,page===10?api('sms'):null])
  if(request!==generation)return
  state=next
  if(rows)subscribers=rows
  if(logs)audit=logs
  if(core)coreConfig=core
  if(accounts)webUsers=accounts
  if(sms)smsRows=sms
  render()
 }catch(err){
  if(request===generation){
   $('#notice').hidden=false
   $('#notice').textContent='刷新失败 · '+err.message
   $('#stamp').textContent='数据未更新'
  }
 }
}
const active=e=>!e.end
const pending=e=>active(e)&&!e.ack
const status=s=>badge(s,s==='Idle'?'blue':s==='PSM'?'gray':'')
const severity=e=>badge(e.level,e.level==='严重'?'red':'amber')
const canEditHss=s=>isAdmin()
const canControlUe=s=>isAdmin()&&(s.demo||s.admin_online)

function updateTopBar(s){
 const cores=[]
 if(s.demo||s.amf_online)cores.push('AMF')
 if(s.demo||s.mme_online)cores.push('MME')
 const coreBadge=cores.length?badge(`融合核心 ${cores.join(' · ')} · SMF/UPF · UDM/HSS`,'purple'):''
 $('#mode').innerHTML=(s.demo?badge('演示环境','blue'):s.online?badge('采集正常'):badge('采集中断','red'))+coreBadge
 $('#bell').classList.toggle('hot',s.events.some(pending))
 const alarms=s.events.filter(pending).length
 if($('#alarmCount')){
  $('#alarmCount').hidden=!alarms
  $('#alarmCount').textContent=alarms
 }
 $('#stamp').textContent='自动刷新 · '+clock(s.time)
}

function render(){
 const s=state
 updateTopBar(s)
 let notice=''
 let noticeOk=false
 if(page===1){
  if(!isAdmin()){notice='当前账号为普通权限，只能查看签约参数。';noticeOk=true}
  else if(s.demo){notice='演示环境 · 支持在线签约增删改、APN/TAC 准入策略与终端实时管控，重启后重置。'}
  else if(s.locked&&s.admin_online){notice='核心网运行中 · 签约修改将写入数据库并实时通知核心网热同步生效。';noticeOk=true}
  else if(s.locked){notice='核心网运行中但管理接口未连接 · 签约将写入数据库，核心网会在数秒内自动加载，或开启管理接口实现即时同步。'}
  else{notice='当前核心网未运行，签约修改会写入数据库，下次启动时加载。'}
 }else if(page===2 && !s.demo && !s.admin_online && s.online){
  notice='提示：请确认 MME(:9091) 或 AMF(:9092) 管理接口已启动后，可在此页面对在线 UE 执行寻呼、释放连接与强制下线。'
 }else if(page===10){
  notice=!isAdmin()?'当前账号为普通权限，只能查看短信记录。':s.demo?'演示环境 · 下发短信只保存在当前进程内存中。':(!s.admin_online?'请确认 MME(:9091) 或 AMF(:9092) 管理接口已启动后，才能读取和下发短信。':'按 15 位 IMSI 下发短信。终端空闲时先入库，恢复连接后再投递。')
  noticeOk=isAdmin()&&(s.demo||s.admin_online)
 }else if(page===8){
  notice=!isAdmin()?'当前账号只有查看权限，不能修改核心网参数。':s.demo?'演示环境 · 配置只保存在当前进程内存中。':'请按 NTN 5GC、TN 5GC、LTE EPC、IoT EPC 分页修改。保存后写入 data/epc.db，点击「重启核心网与 IMS」立即重渲染配置并热生效。'
  noticeOk=true
 }else if(page===9){
  notice='管理员可注册登录账号。普通用户只能查看参数，不能改配置、签约或重启核心网。'
  noticeOk=true
 }else if(!isAdmin()){
  notice='当前账号为普通权限，只能查看参数。'
  noticeOk=true
 }else if(!s.online){
  notice='未收到有效的核心网快照，在线数据暂不可用。'
 }
 $('#notice').hidden=!notice
 $('#notice').classList.toggle('ok',noticeOk)
 $('#notice').textContent=notice
 if(!page)return overview(s)
 if(page===5)return performanceView(s)
 if(page===8)return configView()
 if(page===9){
  if($('[data-action=user_add]'))$('[data-action=user_add]').disabled=false
  return usersView()
 }
 if(page===4&&$('[data-action=limits]'))$('[data-action=limits]').disabled=false
 if(page===1&&$('[data-action=add]'))$('[data-action=add]').disabled=!canEditHss(s)
 if(page===10&&$('[data-action=sms_send]'))$('[data-action=sms_send]').disabled=!isAdmin()||(!s.demo&&!s.admin_online)
 list(s)
}
function table(head,body,compact=false){
 return `<div class="scroll"><table class="${compact?'compact':''}"><thead><tr>${head.map(v=>'<th>'+v+'</th>').join('')}</tr></thead><tbody>${body.map(row=>'<tr>'+row.map(v=>'<td>'+v+'</td>').join('')+'</tr>').join('')}</tbody></table>${body.length?'':'<div class="empty">暂无记录</div>'}</div>`
}
const title=(name,i)=>`<div class="panelTitle"><h3>${name}</h3><button class="link" data-page="${i}">查看全部 ›</button></div>`
function overview(s){
 const scoped=statusRat?s.users.filter(u=>ueRat(s,u[0])===statusRat):s.users
 const counts=['Connected','Idle','PSM'].map(k=>scoped.filter(u=>u[2]===k).length)
 const n=scoped.length, total=s.users.length, a=s.events.filter(active), pct=i=>n?100*counts[i]/n:0
 const ratRows=RAT_TABS.map(r=>{
  const group=s.users.filter(u=>ueRat(s,u[0])===r.id)
  const c=['Connected','Idle','PSM'].map(k=>group.filter(u=>u[2]===k).length)
  return {id:r.id,title:r.title,n:group.length,c}
 })
 const allTacs=new Set()
 for(const b of s.bases){
  const tacs=s.enb_meta?.[b[0]]?.tacs||[b[2]]
  for(const t of tacs)if(t&&t!=='-1')allTacs.add(t)
 }
 const apnCount=(s.apns&&s.apns.length)||1
 const gnbCount=s.bases.filter(b=>isGnb(b[0])).length, enbCount=s.bases.length-gnbCount
 const ratHint=s.online?ratRows.filter(r=>r.n).map(r=>r.title+' '+r.n).join('  ·  '):'注册状态未知'
 const cards=[
 ['签约用户',s.count,`UDM / HSS 签约 · ${apnCount} 个 DNN/APN 域`,1,'blue'],
 ['在线 UE',s.online?total:'—',s.online?ratHint:'注册状态未知',2,'mint'],
 ['接入基站',s.online?s.bases.length:'—',s.online?`gNB ${gnbCount} · eNB ${enbCount} · ${allTacs.size||1} 个 TAC`:'NG / S1 活动关联',3,'purple'],
 ['活动告警',a.length,'待确认 '+a.filter(pending).length,4,'amber']]
 const top=s.users.filter(u=>u[4]!=null&&(!rateRat||ueRat(s,u[0])===rateRat)).sort((a,b)=>b[4]+b[5]-a[4]-a[5]).slice(0,5)
 const latest=s.history.at(-1)
 const colors=['#2763ed','#11bba0','#93baff']
 const ratThru=RAT_TABS.map(r=>{
  const group=s.users.filter(u=>ueRat(s,u[0])===r.id&&u[2]==='Connected')
  return {title:r.title,down:group.reduce((n,u)=>n+(u[5]||0),0),up:group.reduce((n,u)=>n+(u[4]||0),0)}
 })
 const apnBar=(s.apns&&s.apns.length)?`<div class="apnStrip">${s.apns.map(p=>`<div class="apnChip" data-page="6"><b>${esc(p.apn)}</b><small>${esc(p.cidr)}</small>${p.isolate_ues?badge('终端隔离','amber'):badge('域间隔离','blue')}<span>会话 <b>${p.active_sessions}</b> · 可用 ${p.free}/${p.capacity}</span></div>`).join('')}</div>`:''
 $('#content').innerHTML=`
 <div class="cards">${cards.map(([name,num,sub,i,c])=>`<article class="card" data-page="${i}"><span>${name}</span><div class="tile ${c}">${icon(icons[i])}</div><strong>${num.toLocaleString()}</strong><small>${sub}</small></article>`).join('')}</div>
 ${apnBar}
 <div class="grid"><section class="panel"><div class="panelTitle"><h3>实时吞吐量</h3><select id="range"><option value="60">最近 1 分钟</option><option value="300">最近 5 分钟</option></select></div>
 <div class="chart"><div class="legend"><i class="dot" style="color:${colors[0]}"></i>下行 <b>${rate(latest[2])}</b><i class="dot" style="color:${colors[1]}"></i>上行 <b>${rate(latest[1])}</b></div><canvas aria-label="上行和下行速率趋势"></canvas>
 <div class="ratThru">${ratThru.map(r=>`<div><b>${r.title}</b><small>↓ ${rate(r.down)} · ↑ ${rate(r.up)}</small></div>`).join('')}</div></div></section>
 <section class="panel"><div class="panelTitle"><h3>UE 状态分布</h3><select id="statusRat" aria-label="按制式筛选状态">${ratOptions(statusRat,'全部网络')}</select></div>
 <div class="ringBox"><div class="ring" style="background:${n?'conic-gradient('+colors[0]+' 0 '+pct(0)+'%,'+colors[1]+' 0 '+(pct(0)+pct(1))+'%,'+colors[2]+' 0)':'#edf1f7'}"><div><strong>${s.online?n:'—'}</strong><small>${statusRat?ratTitle(statusRat):'在线 UE'}</small></div></div>
 <div class="states">${counts.map((v,i)=>`<div class="row"><i class="dot" style="color:${colors[i]}"></i>${['连接态','空闲态','PSM'][i]}<div class="spacer"></div><b>${s.online?v:'—'}</b><small>${n?Math.round(pct(i))+'%':'—'}</small></div>`).join('')}</div></div>
 <div class="ratSplit">${ratRows.map(r=>`<button type="button" class="ratRow${statusRat===r.id?' active':''}" data-action="status_rat" data-id="${r.id}"><b>${r.title}</b><span>${s.online?r.n:'—'}</span><small>${s.online?`连接 ${r.c[0]} · 空闲 ${r.c[1]} · PSM ${r.c[2]}`:'—'}</small></button>`).join('')}</div>
 <div class="row" style="padding:0 22px 18px"><small>默认池 IPv4 可用</small><div class="spacer"></div><b>${s.free?.toLocaleString()??'—'}</b><small>/ ${s.capacity.toLocaleString()}</small></div></section>
 <section class="panel"><div class="panelTitle"><h3>用户速率 TOP 5</h3><div class="row"><select id="rateRat" aria-label="按制式筛选速率">${ratOptions(rateRat)}</select><button class="link" data-page="2">查看全部 ›</button></div></div>${table(['排名','IMSI','制式','APN / 模式','下行速率','上行速率'],top.map((u,i)=>{
  const meta=s.ue_meta?.[u[0]]||{}
  return ['<span class="rank">'+(i+1)+'</span>',jump('profile',u[0]),badge(ratTitle(ueRat(s,u[0])),'blue'),`${esc(meta.apn||'默认')} · ${badge(meta.mode||'UP','gray')}`,rate(u[5]),rate(u[4])]
 }),true)}</section>
 <section class="panel">${title('最新告警',4)}${s.events.slice(0,4).map(e=>`<div class="event">${severity(e)}<div>${esc(e.name)}<small>${clock(e.time)} · ${e.end?'已恢复':e.ack?'已确认':'待确认'}</small></div></div>`).join('')||'<p class="empty">暂无告警</p>'}</section></div>`
 $('#range').value=span
 $('#range').onchange=e=>{span=Number(e.target.value);e.target.blur();chart()}
 $('#statusRat').onchange=e=>{statusRat=e.target.value;e.target.blur();overview(state)}
 $('#rateRat').onchange=e=>{rateRat=e.target.value;e.target.blur();overview(state)}
 chart()
}
function chart(){
 const el=$('canvas')
 if(!el)return
 const w=el.clientWidth,h=el.clientHeight,d=devicePixelRatio,ctx=el.getContext('2d')
 el.width=w*d;el.height=h*d;ctx.scale(d,d)
 const end=state.history.at(-1)[0],samples=state.history.filter(r=>end-r[0]<=span)
 const peak=Math.max(1,...samples.flatMap(r=>r.slice(1).map(v=>8*v)))
 const unit=peak>=1e6?1e6:peak>=1e3?1000:1
 const step=Math.pow(10,Math.floor(Math.log10(peak/unit)))/2
 const max=Math.ceil(peak/unit/step)*step
 const x=t=>50+(w-80)*(1-(end-t)/span),y=v=>23+(h-50)*(1-v/max)
 ctx.fillStyle='#8190a8';ctx.font='11px Segoe UI, sans-serif'
 ctx.fillText(unit===1e6?'Mbps':unit===1000?'Kbps':'bps',3,11)
 for(let i=0;i<=4;i++){
  const v=i*max/4,yy=y(v)
  ctx.fillText(String(+v.toFixed(2)),4,yy+4)
  ctx.strokeStyle='#e7edf6';ctx.beginPath();ctx.moveTo(49,yy);ctx.lineTo(w-28,yy);ctx.stroke()
  if(w>420||i%2===0)ctx.fillText(clock(end-span*i/4),x(end-span*i/4)-22,h-5)
 }
 for(const [index,color] of [[2,'#2763ed'],[1,'#0eb597']]){
  const areas=[]
  let segment=[]
  for(const r of samples){
   if(r[index]==null){if(segment.length)areas.push(segment);segment=[]}
   else segment.push([x(r[0]),y(r[index]*8/unit)])
  }
  if(segment.length)areas.push(segment)
  for(const points of areas){
   ctx.beginPath()
   points.forEach(p=>ctx.lineTo(...p))
   ctx.strokeStyle=color;ctx.lineWidth=2;ctx.lineJoin='round';ctx.stroke()
   ctx.lineTo(points.at(-1)[0],y(0));ctx.lineTo(points[0][0],y(0))
   const gradient=ctx.createLinearGradient(0,20,0,y(0))
   gradient.addColorStop(0,color+'40');gradient.addColorStop(1,color+'03')
   ctx.fillStyle=gradient;ctx.fill()
  }
 }
}
window.addEventListener('resize',chart)

function ueActionButtons(imsi,ueState,enabled){
 const dis=enabled?'':'disabled'
 const btns=[]
 if(ueState==='Idle')btns.push(`<button class="miniBtn" data-action="ue_op" data-op="page" data-id="${esc(imsi)}" ${dis}>寻呼</button>`)
 if(ueState==='Connected')btns.push(`<button class="miniBtn" data-action="ue_op" data-op="release_s1" data-id="${esc(imsi)}" ${dis}>释放连接</button>`)
 btns.push(`<button class="miniBtn danger" data-action="ue_op" data-op="detach" data-id="${esc(imsi)}" ${dis}>下线</button>`)
 return `<div class="row compactActions">${btns.join('')}</div>`
}

function list(s){
 const query=$('#query').value.trim().toLowerCase(),filter=$('#filter')?.value
 let rows,head,format,prefix='',values
 const editable=canEditHss(s),controllable=canControlUe(s)
 if(page===1){
  head=['用户名称','IMSI','MSISDN / 5G 切片','状态','允许 DNN/APN','允许 TAC','QCI/5QI · AMBR','分配方式','UE IP','操作']
  rows=subscribers.filter(r=>{
   if(!filter)return true
   if(filter==='已启用')return r.enabled!=='0'
   if(filter==='已停用')return r.enabled==='0'
   return (r.ip==='dynamic'?'动态':'静态')===filter
  })
  if(scope)rows=rows.filter(r=>r.imsi===scope.imsi)
  values=r=>[r.name,r.imsi,`${r.msisdn||'—'} / SST ${r.slice_sst||'1'}${r.slice_sd?':'+r.slice_sd:''}`,r.enabled==='0'?'已停用':'已启用',r.allowed_apns||'*',r.allowed_tacs||'*',`QCI ${r.qci} / ${r.ambr||'0:0'}`,r.ip==='dynamic'?'动态':'静态',r.ip]
  format=r=>{
   const en=r.enabled!=='0'
   const ambrText=(!r.ambr||r.ambr==='0:0')?'不限速':`${r.ambr_ul||0}↑/${r.ambr_dl||0}↓ kbps`
   const sliceText=`SST ${r.slice_sst||'1'}${r.slice_sd?'/'+r.slice_sd:''}`
   const imsSlice=`${r.msisdn?esc(r.msisdn):'<span class="muted">未配号</span>'} ${badge(sliceText,'blue')}`
   return [esc(r.name),esc(r.imsi),imsSlice,en?badge('启用'):badge('停用','red'),
    (!r.allowed_apns||r.allowed_apns==='*')?badge('全部 DNN/APN','gray'):esc(r.allowed_apns),
    (!r.allowed_tacs||r.allowed_tacs==='*')?badge('全部 TAC','gray'):esc(r.allowed_tacs),
    `QCI/5QI ${esc(r.qci)} <small class="muted">(${esc(ambrText)})</small>`,
    r.ip==='dynamic'?badge('动态','blue'):badge('静态'),r.ip==='dynamic'?'—':esc(r.ip),
    editable?`<div class="row compactActions"><button class="link" data-action="edit" data-id="${esc(r.imsi)}">编辑</button><button class="link" data-action="toggle_sub" data-id="${esc(r.imsi)}">${en?'停用':'启用'}</button><button class="link danger" data-action="delete" data-id="${esc(r.imsi)}">删除</button></div>`:'—']
  }
 }else if(page===2){
  head=['IMSI','制式','IMEI','UE IP','DNN / APN','TAC / 基站','接入模式','状态','下行速率','上行速率','在线控制']
  rows=s.users.filter(r=>{
   if(!filter)return true
   const meta=s.ue_meta?.[r[0]]||{}
   return r[2]===filter||meta.mode===filter||ratTitle(ueRat(s,r[0]))===filter
  }).sort((a,b)=>b[5]+b[4]-a[5]-a[4])
  if(scope)rows=rows.filter(r=>scope.base?(r[3]===scope.base||s.ue_meta?.[r[0]]?.last_enb===scope.base):r[0]===scope.imsi)
  values=r=>{
   const meta=s.ue_meta?.[r[0]]||{}
   const ipShow=[r[1],meta.ipv6].filter(Boolean).join(' / ')
   const locShow=[meta.tac?`TAC ${meta.tac}`:'',r[3]||(meta.last_enb?ranLabel(meta.last_enb)+' (末次)':'')].filter(Boolean).join(' · ')
   return [r[0],ratTitle(ueRat(s,r[0])),meta.imei||'',ipShow,meta.apn||'',locShow,meta.mode||'UP',r[2],rate(r[5]),rate(r[4])]
  }
  format=r=>{
   const meta=s.ue_meta?.[r[0]]||{}
   const enbShow=r[3]?ranLabel(r[3]):(meta.last_enb?ranLabel(meta.last_enb)+' (末次)':'—')
   const tacShow=meta.tac?`TAC ${meta.tac} · `:'';
   const modeColor=meta.mode==='CP'||meta.mode==='NR'?'blue':meta.mode==='Non-IP'?'amber':meta.mode==='VoNR'||meta.mode==='VoLTE'?'purple':'gray'
   const ipShow=[r[1],meta.ipv6].filter(Boolean).join(' / ')||'—'
   return [jump('profile',r[0]),badge(ratTitle(ueRat(s,r[0])),'blue'),esc(meta.imei||'—'),esc(ipShow),meta.apn?badge(meta.apn,'blue'):'—',esc(tacShow+enbShow),
    badge(meta.mode||'UP',modeColor),status(r[2]),rate(r[5]),rate(r[4]),controllable?ueActionButtons(r[0],r[2],true):'—']
  }
 }else if(page===3){
  head=['基站 ID','类型','基站名称','SCTP 关联 ID','支持 TAC 列表','关联/驻留 UE','NG / S1 状态']
  rows=s.bases.filter(r=>!filter||ranKind(r[0])===filter)
  const counts=new Map()
  for(const u of s.users){
   const bId=u[3]||s.ue_meta?.[u[0]]?.last_enb
   if(bId)counts.set(bId,(counts.get(bId)||0)+1)
  }
  values=r=>{
   const tacs=(s.enb_meta?.[r[0]]?.tacs||[r[2]]).filter(t=>t&&t!=='-1')
   return [r[0],ranKind(r[0]),r[3],r[1],tacs.join(';')||'—',counts.get(r[0])||0,'在线']
  }
  format=r=>{
   const tacs=(s.enb_meta?.[r[0]]?.tacs||[r[2]]).filter(t=>t&&t!=='-1')
   const tacBadges=tacs.length?tacs.map(t=>badge('TAC '+t,'blue')).join(' '):'—'
   return [esc(r[0]),badge(ranKind(r[0]),isGnb(r[0])?'purple':'blue'),esc(r[3]),esc(r[1]),tacBadges,jump('base',r[0],(counts.get(r[0])||0)+' 台'),badge(isGnb(r[0])?'NG 在线':'S1 在线')]
  }
 }else if(page===6){
  head=['UE 地址','所属 DNN/APN','分配方式','IMSI','签约名称','地址状态','基站']
  const pool=addressPool(s)
  prefix=pool.html
  rows=pool.rows.filter(r=>!filter||filter===r.type||filter===r.status)
  values=r=>[r.ip,r.apn,r.type,r.imsi,r.name,r.status,r.base]
  format=r=>[esc(r.ip),r.apn?badge(r.apn,'blue'):'—',badge(r.type,r.type==='静态'?'blue':'gray'),
   r.status==='使用中'?jump('profile',r.imsi):esc(r.imsi),esc(r.name),
   badge(r.status,{'已预留':'blue','异常':'red','未知':'gray'}[r.status]),esc(r.base?ranLabel(r.base):'—')]
 }else if(page===7){
  head=['操作时间','操作','对象','结果']
  prefix='<p class="note">当前管理进程最近 500 条操作记录 · 包含登录、签约热变更、阈值调整与在线 UE 管控</p>'
  rows=audit.filter(r=>!filter||r.result===filter)
  values=r=>[date(r.time),r.action,r.target,r.result]
  format=r=>[...values(r).slice(0,3).map(esc),badge(r.result,r.result==='成功'?'':'red')]
 }else if(page===4){
  prefix=`<p class="note">活动 ${s.events.filter(active).length} · 待确认 ${s.events.filter(pending).length} · 已恢复 ${s.events.filter(e=>e.end).length}</p>`
  values=e=>[e.level,e.name,date(e.time),e.end?date(e.end):'',e.end?'已恢复':'活动',e.ack?'已确认':'']
  head=['级别','告警内容','发生时间','恢复时间','状态','操作']
  rows=s.events.filter(e=>!filter||(filter==='未确认'?pending(e):filter==='活动'?!e.end:e.end))
  format=e=>[severity(e),esc(e.name),date(e.time),e.end?date(e.end):'—',e.end?badge('已恢复'):badge('活动','red'),e.ack?'已确认':e.end||!isAdmin()?'—':`<button class="link" data-action="ack" data-id="${e.id}">确认告警</button>`]
 }else if(page===10){
  const stateText=st=>({delivered:'已投递',stored:'待投递',failed:'失败'}[st]||st||'—')
  const fromText=v=>(!v||/^0+$/.test(v))?'网管':v
  head=['时间','来源','目标 IMSI','目标号码','内容','状态']
  rows=smsRows.filter(r=>!filter||stateText(r.state)===filter)
  values=r=>[date(r.ts),fromText(r.from_imsi),r.to_imsi,r.dest,r.text,stateText(r.state)]
  format=r=>[date(r.ts),esc(fromText(r.from_imsi)),r.to_imsi?jump('profile',r.to_imsi):'—',esc(r.dest||'—'),esc(r.text),
   badge(stateText(r.state),r.state==='failed'?'red':r.state==='stored'?'amber':'')]
 }else{
  head=['账号','权限','状态']
  rows=[]
  format=()=>[]
 }
 if(query)rows=rows.filter(r=>{
  const text=(values?values(r):Object.values(r)).join(' ').toLowerCase()
  return text.includes(query)
 })
 exportRows={head:(page===1||page===2)?head.slice(0,-1):head,rows,values}
 $('[data-action=export]').disabled=!rows.length
 const total=Math.max(1,Math.ceil(rows.length/limit))
 cursor=Math.min(cursor,total-1)
 $('#content').innerHTML=prefix+`<section class="panel">${table(head,rows.slice(cursor*limit,cursor*limit+limit).map(format))}
 <div class="row pager"><small>共 ${rows.length} 条</small><div class="spacer"></div><button data-action="prev" ${cursor?'':'disabled'}>上一页</button><small>${cursor+1} / ${total}</small><button data-action="next" ${cursor+1<total?'':'disabled'}>下一页</button></div></section>`
}
function jump(action,id,text=id){
 return `<button class="link" data-action="${action}" data-id="${esc(id)}">${esc(text)}</button>`
}
function summaryCards(items){
 return '<div class="cards infoCards">'+items.map(([name,value,description])=>
  `<div class="card"><span>${name}</span><strong>${esc(value??'—')}</strong><small>${esc(description)}</small></div>`).join('')+'</div>'
}
function performanceView(s){
 const m=s.metrics||{},d=s.delta||{}
 const fiveg=s.users.filter(u=>['ntn5gc','tn5gc'].includes(ueRat(s,u[0]))).length
 const viewMetrics=Object.assign({},m,{amf_online_ues:s.online?fiveg:m.amf_online_ues})
 const groups=[
  ['5G NG 接入','gNB / AMF',[['NG Setup 成功','ng_setup_ok'],['已注册 5G UE','amf_online_ues']]],
  ['4G S1 接入','eNB / MME',[['建链成功','s1_setup_ok'],['建链失败','s1_setup_fail'],['过载开始通知','s1ap_overload_start_tx'],['S1AP 解码错误','s1ap_decode_errors']]],
  ['注册与更新','5GS / EPS NAS',[['附着 / 注册请求','attach_requests'],['附着 / 注册接受','attach_accepts'],['附着 / 注册完成','attach_completes'],['跟踪区更新请求','tau_requests'],['跟踪区更新接受','tau_accepts'],['未知 GUTI / 5G-GUTI','tau_unknown_guti'],['跟踪区更新拒绝','tau_rejects']]],
  ['移动性与业务','AMF / MME',[['业务请求','service_requests'],['发起寻呼总计','paging_sent'],['寻呼失败','paging_failed'],['PSM 授予','psm_granted']]],
  ['三级智能寻呼','Smart Paging',[['一级精准寻呼 (末次基站)','paging_stage1_enb'],['二级跟踪区寻呼 (当前 TAC)','paging_stage2_tac'],['三级列表寻呼 (TAI List)','paging_stage3_talist'],['下行并发寻呼合并','paging_coalesced']]],
  ['会话与转发','SMF / UPF · SGW-C/U',[['Echo 请求','gtpc_echo_tx'],['创建会话失败','gtpc_create_session_fail'],['路径异常','gtpc_path_failures'],['下行缓存过期','spgw_dl_expired']]],
  ['安全隔离与管控','UDM/HSS · GTP-U',[['DNN/APN 越权隔离丢包','apn_isolation_dropped'],['GTP-U 非法报文丢弃','gtpu_invalid_dropped'],['鉴权 / 策略拒绝','hss_auth_reject'],['网管强制下线次数','admin_force_detaches']]],
  ['短信与标识','IMS / NAS SMS',[['上行短信接收','sms_mo_rx'],['下行短信投递','sms_mt_tx'],['短信 CP-ACK','sms_cp_ack_rx'],['IMEI / IMEISV / PEI 采集','imei_collected']]],
  ['QoS 与 IoT 能力开放','UPF · SCEF T6a',[['上行 AMBR 丢包','ambr_ul_dropped'],['下行 AMBR 丢包','ambr_dl_dropped'],['Diameter 收包','scef_diameter_rx'],['Diameter 发包','scef_diameter_tx']]]
 ]
 const cards=summaryCards([
  ['融合控制面',s.online?`${s.amf_online||s.demo?'AMF 在线':'AMF 离线'} · ${s.mme_online||s.demo?'MME 在线':'MME 离线'}`:null,`5G UE ${s.online?fiveg:'—'} · 4G/IoT UE ${s.online?s.users.length-fiveg:'—'}`],
  ['核心网负载保护',s.online?(s.busy?'过载':'未触发'):null,'已注册 UE '+(s.online?s.users.length:'—')],
  ['用户面会话',m.spgw_sessions,'下行缓存队列 '+(m.spgw_dl_queued??'—')],
  ['UDM / HSS 签约',s.count,'可用 PDU 缓冲 '+(m.pool_available?.toLocaleString()??'—')]
 ])
 $('#content').innerHTML=cards+`<div class="row note"><span>累计值自融合核心网启动起统计 · 增量窗口 ${s.interval} 秒（最长 60 秒）</span><div class="spacer"></div><button class="link" data-page="4">查看告警 ›</button></div>`+
 (!Object.keys(m).length?'<div id="missing">缺少性能指标，请检查 AMF / MME 快照采集。</div>':'')+
 '<div class="kpis">'+groups.map(([name,type,items])=>
  `<section class="panel"><div class="panelTitle"><h3>${name}</h3><small>${type}</small></div>${table(['指标','累计次数','窗口增量'],items.map(([label,key])=>{
   const n=d[key]
   const bad=/fail|reject|error|expired|overload|dropped/.test(key)
   return [label,viewMetrics[key]?.toLocaleString()??'—',n==null?'—':n?badge('+'+n.toLocaleString(),bad?'amber':'blue'):'0']
  }))}</section>`).join('')+'</div>'
}
function addressPool(s){
 const contracts=new Map(subscribers.map(r=>[r.imsi,r]))
 const reserved=new Map()
 for(const r of subscribers){
  if(r.ip==='dynamic')continue
  for(const ip of String(r.ip).split(','))if(ip)reserved.set(ip,r)
 }
 const occupied=new Map()
 for(const [,ip] of s.users){
  if(ip)occupied.set(ip,(occupied.get(ip)||0)+1)
 }
 for(const [imsi] of s.users){
  const v6=s.ue_meta?.[imsi]?.ipv6
  if(v6)occupied.set(v6,(occupied.get(v6)||0)+1)
 }
 const defaultApnName=(s.apns&&s.apns[0]?.apn)||'默认池'
 const normApn=a=>(!a||a==='default')?defaultApnName:a
 const rows=[]
 const mark=(ip,imsi,base,meta,user)=>{
  if(!ip)return
  const fixed=reserved.get(ip)
  const userIps=user&&user.ip!=='dynamic'?String(user.ip).split(',').filter(Boolean):[]
  const sameFamily=userIps.filter(item=>item.includes(':')===ip.includes(':'))
  const invalid=!user||(occupied.get(ip)||0)>1||(fixed&&fixed.imsi!==imsi)||(sameFamily.length&&!sameFamily.includes(ip))
  rows.push({imsi,ip,base:base||meta.last_enb||'',apn:normApn(meta.apn),type:userIps.includes(ip)?'静态':'动态',name:user?.name||'无签约',status:invalid?'异常':'使用中'})
 }
 for(const [imsi,ip,,base] of s.users){
  const user=contracts.get(imsi),meta=s.ue_meta?.[imsi]||{}
  mark(ip,imsi,base,meta,user)
  mark(meta.ipv6,imsi,base,meta,user)
 }
 const bindings=new Set()
 for(const u of s.users){
  if(u[1])bindings.add(u[0]+'|'+u[1])
  const v6=s.ue_meta?.[u[0]]?.ipv6
  if(v6)bindings.add(u[0]+'|'+v6)
 }
 for(const [ip,user] of reserved){
  if(occupied.has(ip)&&bindings.has(user.imsi+'|'+ip))continue
  rows.push({ip,apn:user.allowed_apns&&user.allowed_apns!=='*'?user.allowed_apns:defaultApnName,imsi:user.imsi,name:user.name,type:'静态',status:!s.online?'未知':occupied.has(ip)?'异常':'已预留'})
 }
 const anomalies=rows.filter(r=>r.status==='异常').length
 const isoDrops=s.metrics?.apn_isolation_dropped??0
 const apnList=(s.apns&&s.apns.length)?s.apns:[{apn:'默认 SGi',cidr:s.net,gateway:s.gateway,isolate_ues:false,capacity:s.capacity,free:s.free??0,active_sessions:occupied.size}]
 const apnPanels=apnList.map(p=>{
  const pct=s.online&&p.capacity?Math.min(100,Math.max(0,100*(1-p.free/p.capacity))):null
  return `<section class="panel pool"><div class="row"><b>DNN / APN · ${esc(p.apn)}</b><small>${esc(p.cidr)}${p.ipv6_prefix?' · '+esc(p.ipv6_prefix):''} · 网关 ${esc(p.gateway)}</small>${p.isolate_ues?badge('终端间二层/三层隔离','amber'):badge('跨 DNN/APN 隔离保护','blue')}<span class="spacer"></span><small>活动会话 <b>${p.active_sessions}</b> · 可用 <b>${p.free?.toLocaleString()??'—'}</b> / ${p.capacity?.toLocaleString()}</small><b>${pct==null?'—':pct.toFixed(2)+'%'}</b></div><progress max="100" value="${pct??0}"></progress></section>`
 }).join('')
 const html=summaryCards([
  ['活跃 DNN / APN 域',apnList.length,`跨域越权拦截 ${isoDrops.toLocaleString()} 包`],
  ['默认池可用',s.free,'配置容量 '+s.capacity.toLocaleString()],
  ['在线地址',s.online?occupied.size:null,'静态预留 '+reserved.size+' 个'],
  ['异常记录',s.online?anomalies:null,'重复、无签约或地址不符']
 ])+apnPanels
 return {html,rows}
}
function downloadCSV(){
 if(!exportRows)return
 const {head,rows,values}=exportRows
 function line(cells){
  return cells.map(value=>{
   let text=String(value??'')
   if(/^[\s]*[=+@-]|^0[0-9]+$/.test(text))text="'"+text
   return '"'+text.replaceAll('"','""')+'"'
  }).join(',')
 }
 const file=new Blob(['\ufeff',line(head),'\r\n',rows.map(r=>line(values(r))).join('\r\n')],{type:'text/csv;charset=utf-8'})
 const a=document.createElement('a')
 a.href=URL.createObjectURL(file)
 a.download=pages[page]+'-'+Date.now()+'.csv'
 a.click()
 setTimeout(()=>URL.revokeObjectURL(a.href),3000)
}
async function runUeOp(op,imsi,closeDialog=false){
 const label={page:'已向终端发起智能寻呼',release_s1:'已释放终端无线连接',detach:'已强制终端下线',disable_and_detach:'已封禁签约并强制下线'}[op]||'操作已执行'
 await api('ue_action',{action:op,imsi})
 if(closeDialog)$('dialog').close()
 toast(label+' ('+imsi+')')
 await refresh(true)
}
function profile(id){
 const u=state.users.find(row=>row[0]===id)
 if(!u)return toast('终端已离线')
 const meta=state.ue_meta?.[id]||{}
 const bId=u[3]||meta.last_enb
 const b=state.bases.find(row=>row[0]===bId)
 const controllable=canControlUe(state)
 const dis=controllable?'':'disabled'
 const form=$('#editor')
 form.onsubmit=e=>e.preventDefault()
 form.innerHTML=`<div class="row"><h2>UE 连接详情</h2>${badge(ratTitle(ueRat(state,id)),'blue')}${status(u[2])}${badge(meta.mode||'UP','gray')}<span class="spacer"></span><button type="button" class="plain" data-action="close">${icon('close')}</button></div>
 <p>采样时间 ${date(state.time)}</p>
 <dl class="profile">${[
  ['IMSI',id],
  ['制式',ratTitle(ueRat(state,id))],
  ['默认 IPv4',u[1]],
  ['IPv6',meta.ipv6||'—'],
  ['接入 DNN / APN',meta.apn||'默认'],
  ['当前 TAC',meta.tac||'—'],
  ['服务 / 末次基站',b?ranLabel(b[0])+' '+b[3]:(bId?ranLabel(bId):'—')],
  ['SCTP 关联',b?.[1]],
  ['下行速率',rate(u[5])],
  ['上行速率',rate(u[4])]
 ].map(([label,v])=>`<div><dt>${label}</dt><dd>${esc(v)||'—'}</dd></div>`).join('')}</dl>
 <div class="row" style="margin-top:16px;flex-wrap:wrap">
  ${u[2]==='Idle'?`<button type="button" data-action="modal_ue_op" data-op="page" data-id="${esc(id)}" ${dis}>主动寻呼</button>`:''}
  ${u[2]==='Connected'?`<button type="button" data-action="modal_ue_op" data-op="release_s1" data-id="${esc(id)}" ${dis}>释放连接</button>`:''}
  <button type="button" class="danger" data-action="modal_ue_op" data-op="detach" data-id="${esc(id)}" ${dis}>强制下线</button>
  <button type="button" class="danger" data-action="modal_ue_op" data-op="disable_and_detach" data-id="${esc(id)}" ${dis}>封禁并踢下线</button>
  <span class="spacer"></span>
  <button type="button" data-action="close">关闭</button>
  <button type="button" class="primary" data-action="contract" data-id="${esc(id)}">查看签约</button>
 </div>`
 $('dialog').showModal()
}
const configTabs=[
 {id:'ntn5gc',title:'NTN 5GC',hint:'星载 / 信关站 5G 与 NR-NTN'},
 {id:'tn5gc',title:'TN 5GC',hint:'地面 5G SA'},
 {id:'lte',title:'LTE EPC',hint:'LTE 接入、用户面与 VoLTE'},
 {id:'iot',title:'IoT EPC',hint:'NB-IoT / CIoT / IoT-NTN'}
]
const configFields={
 mcc:{kind:'text',label:'MCC'},
 mnc:{kind:'text',label:'MNC'},
 amf_name:{kind:'text',label:'AMF 名称'},
 amf_region:{kind:'text',label:'AMF Region ID (0–255)'},
 amf_set:{kind:'text',label:'AMF Set ID (0–1023)'},
 amf_tac_list:{kind:'text',label:'5G NGAP TAC 列表',ph:'如 7;301;302;303'},
 amf_slice_sst:{kind:'text',label:'默认 5G 切片 SST'},
 nia_algo:{kind:'pick',label:'5G 完整性算法 (NIA)',options:['NIA1','NIA2','NIA3']},
 nea_algo:{kind:'pick',label:'5G 加密算法 (NEA)',options:['NEA0','NEA1','NEA2','NEA3']},
 amf_allow_null_cipher:{kind:'flag',label:'允许 5G 空加密 NEA0'},
 amf_ntn_enabled:{kind:'flag',label:'启用 5G NR-NTN 扩展'},
 amf_ntn_orbit:{kind:'pick',label:'5G NTN 卫星轨道',options:['none','leo','meo','geo','othersat']},
 amf_ntn_altitude_km:{kind:'text',label:'5G NTN 轨道高度（km）'},
 amf_ntn_rtt_margin_s:{kind:'text',label:'5G NAS 定时器 RTT 裕量（秒）'},
 amf_nas_sms_enable:{kind:'flag',label:'启用 5G NAS 短信桥'},
 amf_nas_sms_port:{kind:'text',label:'5G NAS 短信桥 SIP 端口'},
 ntn_regenerative:{kind:'flag',label:'星载再生载荷模式（上星部署）'},
 mme_name:{kind:'text',label:'MME 名称'},
 mme_code:{kind:'text',label:'MME Code'},
 mme_group:{kind:'text',label:'MME Group'},
 tac:{kind:'text',label:'4G 主 TAC'},
 tac_list:{kind:'plain',label:'4G 扩展 TAC 列表',ph:'如 7;301;302'},
 mme_bind_addr:{kind:'text',label:'S1-MME 监听地址'},
 gtpu_bind_addr:{kind:'text',label:'GTP-U (S1-U / N3) 地址'},
 strict_tac_check:{kind:'flag',label:'严格 TAC 准入检查'},
 smart_paging:{kind:'flag',label:'LEO 三级智能寻呼'},
 paging_timer:{kind:'text',label:'寻呼定时器 T3413（秒）'},
 encryption_algo:{kind:'pick',label:'4G 加密算法 (EEA)',options:['EEA0','EEA1','EEA2','EEA3']},
 integrity_algo:{kind:'pick',label:'4G 完整性算法 (EIA)',options:['EIA1','EIA2','EIA3']},
 allow_null_cipher:{kind:'flag',label:'允许 4G 空加密 EEA0'},
 ntn_enabled:{kind:'flag',label:'启用 4G IoT-NTN 扩展'},
 ntn_orbit:{kind:'pick',label:'4G NTN 卫星轨道',options:['none','leo','meo','geo','othersat']},
 ntn_altitude_km:{kind:'text',label:'4G NTN 轨道高度（km）'},
 ntn_rtt_margin_s:{kind:'text',label:'4G NAS 定时器 RTT 裕量（秒）'},
 leo_enb_ttl_s:{kind:'text',label:'LEO 基站过顶存活 TTL（秒）'},
 psm_enable:{kind:'flag',label:'允许 PSM 深度休眠'},
 psm_max_t3324_s:{kind:'text',label:'PSM T3324 上限（秒）'},
 psm_min_t3412_ext_s:{kind:'text',label:'PSM T3412 下限（秒）'},
 psm_max_t3412_ext_s:{kind:'text',label:'PSM T3412 上限（秒）'},
 edrx_enable:{kind:'flag',label:'允许 eDRX 扩展非连续接收'},
 edrx_max_cycle_idx:{kind:'text',label:'eDRX 最大周期索引'},
 edrx_max_ptw_idx:{kind:'text',label:'eDRX 最大 PTW 索引'},
 scef_enable:{kind:'flag',label:'启用 SCEF T6a / NIDD 盲区存转'},
 scef_transport:{kind:'pick',label:'SCEF 传输协议',options:['udp','diameter']},
 scef_origin_host:{kind:'text',label:'Diameter Origin-Host'},
 scef_origin_realm:{kind:'text',label:'Diameter Origin-Realm'},
 scef_bind_addr:{kind:'text',label:'SCEF 本地地址'},
 scef_bind_port:{kind:'text',label:'SCEF 本地端口'},
 scef_peer_addr:{kind:'text',label:'SCEF 对端地址'},
 scef_peer_port:{kind:'text',label:'SCEF 对端端口'},
 splmn_rate_ctrl_ul:{kind:'text',label:'服务 PLMN 上行速率（包/6分钟）'},
 apn_rate_ctrl_pkts:{kind:'text',label:'APN 速率控制包数'},
 apn_rate_ctrl_window_s:{kind:'text',label:'APN 速率控制窗口（秒）'},
 rohc_enable:{kind:'flag',label:'控制面 CP-RoHC 头压缩'},
 rohc_max_cid:{kind:'text',label:'RoHC MAX_CID'},
 non_ip_mtu:{kind:'text',label:'Non-IP MTU'},
 cp_to_up_bytes:{kind:'text',label:'CP 转 UP 字节阈值'},
 up_to_cp_pkts:{kind:'text',label:'UP 转 CP 包数阈值'},
 apn:{kind:'text',label:'默认 APN / DNN'},
 dns_addr:{kind:'text',label:'下发 DNS IPv4'},
 dns_ipv6_addr:{kind:'text',label:'下发 DNS IPv6'},
 sgi_if_addr:{kind:'text',label:'主 TUN 网关地址'},
 sgi_if_name:{kind:'text',label:'主 TUN 接口名'},
 sgi_ipv6_prefix:{kind:'text',label:'主 TUN IPv6 /64 前缀'},
 ue_ip_pool_size:{kind:'text',label:'主地址池容量'},
 apn_profiles:{kind:'plain',label:'扩展多 APN 地址池',ph:'如 ims:10.46.0.0/16:isolate_ues=0;iot:10.47.0.0/16:isolate_ues=1'},
 inter_apn_isolation:{kind:'flag',label:'跨 APN 域间三层隔离'},
 default_ue_isolation:{kind:'flag',label:'默认同 APN 终端间隔离'},
 strict_apn_match:{kind:'flag',label:'严格匹配签约 APN'},
 ims_domain:{kind:'plain',label:'IMS 归属域名',ph:'留空按 MCC/MNC 自动生成'},
 ims_pcscf_ip:{kind:'text',label:'P-CSCF 监听地址 (IPv4)'},
 ims_sip_port:{kind:'text',label:'SIP 信令端口'},
 ims_local_call:{kind:'flag',label:'孤岛态直通通话 (VoLTE/VoNR)'},
 ims_sms_bridge:{kind:'flag',label:'跨代短信桥 (SIP MESSAGE ↔ NAS)'},
 ims_rx_enable:{kind:'flag',label:'启用 Diameter Rx 专用语音承载'},
 ims_rtpengine_port:{kind:'text',label:'RTPEngine 控制端口 (ng)'},
 ims_mme_sms_port:{kind:'text',label:'4G MME 短信桥 SIP 端口'},
 ims_sip_fr_timer_ms:{kind:'text',label:'SIP 事务超时 fr_timer（ms）'},
 ims_sip_fr_inv_timer_ms:{kind:'text',label:'SIP 振铃超时 fr_inv_timer（ms）'},
 ims_reg_expires:{kind:'text',label:'IMS 默认注册有效期（秒）'},
 metrics_bind_addr:{kind:'text',label:'本机管理接口地址'},
 metrics_port:{kind:'text',label:'本机管理接口端口'}
}
const configTabSections={
 ntn5gc:[
  {title:'公共 PLMN',hint:'4G / 5G / IMS 共用',fields:['mcc','mnc']},
  {title:'AMF 与 5G 接入',hint:'NGAP · GUAMI · S-NSSAI',fields:['amf_name','amf_region','amf_set','amf_tac_list','amf_slice_sst','gtpu_bind_addr']},
  {title:'5G NAS 安全',hint:'NIA / NEA',fields:['nia_algo','nea_algo','amf_allow_null_cipher']},
  {title:'NR-NTN 与星载参数',hint:'LEO ≤ 1000 km',fields:['amf_ntn_enabled','amf_ntn_orbit','amf_ntn_altitude_km','amf_ntn_rtt_margin_s','ntn_regenerative','amf_nas_sms_enable','amf_nas_sms_port']},
  {title:'用户面 DNN 与地址池',hint:'internet · ims',fields:['apn','dns_addr','dns_ipv6_addr','sgi_if_addr','sgi_if_name','sgi_ipv6_prefix','ue_ip_pool_size','apn_profiles','inter_apn_isolation','default_ue_isolation','strict_apn_match']},
  {title:'IMS / VoNR',hint:'Kamailio + RTPEngine',fields:['ims_domain','ims_pcscf_ip','ims_sip_port','ims_local_call','ims_sms_bridge','ims_rx_enable','ims_rtpengine_port','ims_sip_fr_timer_ms','ims_sip_fr_inv_timer_ms','ims_reg_expires']}
 ],
 tn5gc:[
  {title:'公共 PLMN',hint:'4G / 5G / IMS 共用',fields:['mcc','mnc']},
  {title:'AMF 与 5G 接入',hint:'地面 NGAP · GUAMI · S-NSSAI',fields:['amf_name','amf_region','amf_set','amf_tac_list','amf_slice_sst','gtpu_bind_addr']},
  {title:'5G NAS 安全',hint:'NIA / NEA',fields:['nia_algo','nea_algo','amf_allow_null_cipher']},
  {title:'5G 模式与 NAS 短信',hint:'地面 5G SA 可在此关闭 5G NR-NTN 扩展',fields:['amf_ntn_enabled','amf_ntn_orbit','amf_nas_sms_enable','amf_nas_sms_port']},
  {title:'用户面 DNN 与地址池',hint:'internet · ims',fields:['apn','dns_addr','dns_ipv6_addr','sgi_if_addr','sgi_if_name','sgi_ipv6_prefix','ue_ip_pool_size','apn_profiles','inter_apn_isolation','default_ue_isolation','strict_apn_match']},
  {title:'IMS / VoNR',hint:'Kamailio + RTPEngine',fields:['ims_domain','ims_pcscf_ip','ims_sip_port','ims_local_call','ims_sms_bridge','ims_rx_enable','ims_rtpengine_port','ims_sip_fr_timer_ms','ims_sip_fr_inv_timer_ms','ims_reg_expires']}
 ],
 lte:[
  {title:'公共 PLMN',hint:'4G / 5G / IMS 共用',fields:['mcc','mnc']},
  {title:'MME 与 LTE 接入',hint:'S1-MME · GUTI',fields:['mme_name','mme_code','mme_group','tac','tac_list','mme_bind_addr','gtpu_bind_addr','strict_tac_check','smart_paging','paging_timer']},
  {title:'LTE NAS 安全',hint:'EEA / EIA',fields:['encryption_algo','integrity_algo','allow_null_cipher']},
  {title:'用户面 APN 与地址池',hint:'internet · ims',fields:['apn','dns_addr','dns_ipv6_addr','sgi_if_addr','sgi_if_name','sgi_ipv6_prefix','ue_ip_pool_size','apn_profiles','inter_apn_isolation','default_ue_isolation','strict_apn_match']},
  {title:'IMS / VoLTE',hint:'Kamailio + RTPEngine',fields:['ims_domain','ims_pcscf_ip','ims_sip_port','ims_local_call','ims_sms_bridge','ims_rx_enable','ims_rtpengine_port','ims_mme_sms_port','ims_sip_fr_timer_ms','ims_sip_fr_inv_timer_ms','ims_reg_expires']},
  {title:'MME 管理接口',hint:'4G 现场管理口',fields:['metrics_bind_addr','metrics_port']}
 ],
 iot:[
  {title:'公共 PLMN',hint:'4G / 5G / IMS 共用',fields:['mcc','mnc']},
  {title:'MME 与 IoT 接入',hint:'NB-IoT / eMTC',fields:['mme_name','mme_code','mme_group','tac','tac_list','mme_bind_addr','gtpu_bind_addr','strict_tac_check','smart_paging','paging_timer']},
  {title:'IoT-NTN',hint:'LEO ≤ 1000 km',fields:['ntn_enabled','ntn_orbit','ntn_altitude_km','ntn_rtt_margin_s','ntn_regenerative','leo_enb_ttl_s']},
  {title:'PSM / eDRX',hint:'节能',fields:['psm_enable','psm_max_t3324_s','psm_min_t3412_ext_s','psm_max_t3412_ext_s','edrx_enable','edrx_max_cycle_idx','edrx_max_ptw_idx']},
  {title:'CIoT 与 Non-IP',hint:'CP-RoHC · 速率控制',fields:['rohc_enable','rohc_max_cid','non_ip_mtu','cp_to_up_bytes','up_to_cp_pkts','splmn_rate_ctrl_ul','apn_rate_ctrl_pkts','apn_rate_ctrl_window_s']},
  {title:'SCEF T6a / NIDD',hint:'馈电链盲区存转',fields:['scef_enable','scef_transport','scef_origin_host','scef_origin_realm','scef_bind_addr','scef_bind_port','scef_peer_addr','scef_peer_port']},
  {title:'IoT 用户面与地址池',hint:'iot APN',fields:['apn','dns_addr','dns_ipv6_addr','sgi_if_addr','sgi_if_name','sgi_ipv6_prefix','ue_ip_pool_size','apn_profiles','inter_apn_isolation','default_ue_isolation','strict_apn_match']},
  {title:'LTE NAS 安全与管理接口',hint:'EEA / EIA · MME 管理口',fields:['encryption_algo','integrity_algo','allow_null_cipher','metrics_bind_addr','metrics_port','ims_mme_sms_port','ims_sms_bridge']}
 ]
}
function configFieldHtml(name,cfg,ro){
 const field=configFields[name]
 const value=cfg[name]
 if(field.kind==='plain')return `<label>${field.label}<input name="${name}" value="${esc(value??'')}" ${field.ph?`placeholder="${esc(field.ph)}"`:''} ${ro}></label>`
 if(field.kind==='pick')return `<label>${field.label}<select name="${name}" ${ro}>${field.options.map(v=>`<option ${v===value?'selected':''}>${v}</option>`).join('')}</select></label>`
 if(field.kind==='flag')return `<label>${field.label}<select name="${name}" ${ro}>${['true','false'].map(v=>`<option ${v===(value==='true'?'true':'false')?'selected':''}>${v}</option>`).join('')}</select></label>`
 return `<label>${field.label}<input name="${name}" value="${esc(value??'')}" ${field.ph?`placeholder="${esc(field.ph)}"`:''} required ${ro}></label>`
}
function rememberConfigForm(){
 const form=$('#coreForm')
 if(!form||!coreConfig)return
 Object.assign(coreConfig,Object.fromEntries(new FormData(form)))
}
function configView(){
 const cfg=coreConfig||{}
 const ro=isAdmin()?'':'disabled'
 const sections=configTabSections[configTab]||configTabSections.ntn5gc
 const visible=new Set(sections.flatMap(section=>section.fields))
 const hidden=Object.keys(configFields).filter(name=>!visible.has(name)).map(name=>`<input type="hidden" name="${name}" value="${esc(cfg[name]??'')}">`).join('')
 $('#content').innerHTML=`<form id="coreForm">
 <div class="configTabs">${configTabs.map(tab=>`<button type="button" class="${tab.id===configTab?'active':''}" data-action="config_tab" data-id="${tab.id}"><b>${tab.title}</b><small>${tab.hint}</small></button>`).join('')}</div>
 ${hidden}
 ${sections.map(section=>`<section class="panel"><div class="panelTitle"><h3>${section.title}</h3><small>${section.hint}</small></div><div class="formGrid configGrid">${section.fields.map(name=>configFieldHtml(name,cfg,ro)).join('')}</div></section>`).join('')}
 ${isAdmin()?`<div class="row configActions"><span class="spacer"></span><button type="button" data-action="restart_epc">重启核心网与 IMS</button><button class="primary">保存配置</button></div>`:''}
 </form>`
 if(!isAdmin())return
 $('#coreForm').onsubmit=async e=>{
  e.preventDefault()
  const form=e.target
  const button=form.querySelector('.primary')
  button.disabled=true
  try{
   coreConfig=await api('config',Object.fromEntries(new FormData(form)))
   toast(state.demo?'配置已保存到演示内存':'配置已写入 epc.db，点击「重启核心网与 IMS」立即生效')
   configView()
  }catch(err){
   if(signed)toast(err.message)
   button.disabled=false
  }
 }
}
function usersView(){
 const query=$('#query')?.value.trim().toLowerCase()||'',filter=$('#filter')?.value
 let rows=webUsers.filter(r=>{
  if(filter==='管理员')return r.role==='admin'
  if(filter==='普通用户')return r.role==='viewer'
  if(filter==='已启用')return r.enabled!=='0'
  if(filter==='已停用')return r.enabled==='0'
  return true
 })
 if(query)rows=rows.filter(r=>(r.user+' '+(r.role==='admin'?'管理员':'普通用户')).toLowerCase().includes(query))
 const head=['账号','权限','状态','操作']
 const format=r=>[esc(r.user),r.role==='admin'?badge('管理员','blue'):badge('普通用户','gray'),
  r.enabled==='0'?badge('停用','red'):badge('启用'),
  `<div class="row compactActions"><button class="link" data-action="user_edit" data-id="${esc(r.user)}">改权限</button><button class="link" data-action="user_pass" data-id="${esc(r.user)}">重置密码</button><button class="link" data-action="user_toggle" data-id="${esc(r.user)}">${r.enabled==='0'?'启用':'停用'}</button><button class="link danger" data-action="user_delete" data-id="${esc(r.user)}">删除</button></div>`]
 exportRows={head:head.slice(0,-1),rows,values:r=>[r.user,r.role==='admin'?'管理员':'普通用户',r.enabled==='0'?'已停用':'已启用']}
 if($('[data-action=export]'))$('[data-action=export]').disabled=!rows.length
 const total=Math.max(1,Math.ceil(rows.length/limit))
 cursor=Math.min(cursor,total-1)
 $('#content').innerHTML=`<section class="panel">${table(head,rows.slice(cursor*limit,cursor*limit+limit).map(format))}
 <div class="row pager"><small>共 ${rows.length} 条</small><div class="spacer"></div><button data-action="prev" ${cursor?'':'disabled'}>上一页</button><small>${cursor+1} / ${total}</small><button data-action="next" ${cursor+1<total?'':'disabled'}>下一页</button></div></section>`
}
function passwordForm(forced=false){
 forcedPassword=forced
 const form=$('#editor')
 form.innerHTML=`<h2>${forced?'请先修改默认密码':'修改密码'}</h2><p>${forced?'当前仍在使用默认密码 admin，修改完成前不能进入网管。新密码不能再设为 admin。':'修改后立即写入用户库，下次启动仍然有效。'}</p>
 <label class="setting">原密码<input name="old" type="password" required autocomplete="current-password"></label>
 <label class="setting">新密码<input name="new" type="password" required minlength="5" maxlength="64" autocomplete="new-password"></label>
 <label class="setting">确认新密码<input name="confirm" type="password" required minlength="5" maxlength="64" autocomplete="new-password"></label>
 <div class="error"></div><div class="row"><span class="spacer"></span>${forced?'':'<button type="button" data-action="close">取消</button>'}<button class="primary">保存密码</button></div>`
 form.onsubmit=async e=>{
  e.preventDefault()
  try{
   await api('password',Object.fromEntries(new FormData(form)))
   forcedPassword=false
   $('dialog').close()
   toast('密码已修改')
   if(forced)await enter()
  }catch(err){if(signed)form.querySelector('.error').textContent=err.message}
 }
 $('dialog').showModal()
}
function restartForm(){
 const form=$('#editor')
 form.innerHTML=`<h2>重启核心网与 IMS</h2><p>将依据 data/epc.db 中已保存的 4G/5G NTN 与 IMS 参数重新生成运行配置，并热重启 Open5GS 核心网与 Kamailio IMS 服务（Web 网管保持在线，已连接终端会短暂重连）。</p>
 <div class="error"></div><div class="row"><span class="spacer"></span><button type="button" data-action="close">取消</button><button class="primary">确认重启</button></div>`
 form.onsubmit=async e=>{
  e.preventDefault()
  form.querySelector('.primary').disabled=true
  try{
   const result=await api('restart',{})
   $('dialog').close()
   toast(result.demo?'演示环境已模拟重启核心网':'已触发核心网与 IMS 配置重渲染及热重启')
   await refresh(true)
  }catch(err){
   if(signed){
    form.querySelector('.error').textContent=err.message
    form.querySelector('.primary').disabled=false
   }
  }
 }
 $('dialog').showModal()
}
function userEditor(action,id){
 const row=webUsers.find(r=>r.user===id)||{}
 const form=$('#editor')
 const titles={user_add:'注册登录用户',user_edit:'修改账号权限',user_pass:'重置登录密码',user_delete:'删除登录用户'}
 form.innerHTML=`<div class="row"><h2>${titles[action]}</h2><div class="spacer"></div><button type="button" class="plain" data-action="close">${icon('close')}</button></div>
 ${action==='user_delete'?'<p>确定删除账号 '+esc(id)+'？删除后该账号立即无法登录。</p>':`
 <div class="formGrid">
 ${action==='user_add'?`<label>账号<input name="user" required maxlength="32" placeholder="字母开头，3 到 32 位"></label>`:`<label>账号<input value="${esc(id)}" disabled></label>`}
 ${action==='user_add'||action==='user_pass'?`<label>密码<input name="password" type="password" required minlength="5" maxlength="64" autocomplete="new-password"></label>`:''}
 ${action==='user_add'||action==='user_edit'?`<label>权限<select name="role"><option value="admin" ${row.role==='admin'?'selected':''}>管理员</option><option value="viewer" ${row.role!=='admin'?'selected':''}>普通用户（只可查看）</option></select></label>`:''}
 </div>`}
 <div class="error"></div><div class="row"><div class="spacer"></div><button type="button" data-action="close">取消</button><button class="primary">${action==='user_delete'?'确认删除':'保存'}</button></div>`
 form.onsubmit=async e=>{
  e.preventDefault()
  const data=Object.fromEntries(new FormData(form))
  const payload={action:{user_add:'add',user_edit:'edit',user_pass:'password',user_delete:'delete'}[action],user:id||data.user}
  if(data.password)payload.password=data.password
  if(data.role)payload.role=data.role
  form.querySelector('.primary').disabled=true
  try{
   webUsers=await api('users',payload)
   $('dialog').close()
   toast(action==='user_delete'?'已删除登录用户':'登录用户已保存')
   await refresh(true)
  }catch(err){
   if(signed){
    form.querySelector('.error').textContent=err.message
    form.querySelector('.primary').disabled=false
   }
  }
 }
 $('dialog').showModal()
}
function smsForm(){
 const form=$('#editor')
 form.innerHTML=`<div class="row"><h2>下发短信</h2><div class="spacer"></div><button type="button" class="plain" data-action="close">${icon('close')}</button></div>
 <p>按 15 位 IMSI 投递到目标终端。终端空闲时短信先入库，恢复连接后再下发。</p>
 <div class="formGrid">
 <label>目标 IMSI<input name="imsi" required pattern="[0-9]{15}" maxlength="15" placeholder="15 位数字"></label>
 <label class="wide">短信内容<textarea name="text" required maxlength="160" placeholder="最多 160 个字符"></textarea></label>
 </div>
 <div class="error"></div><div class="row"><div class="spacer"></div><button type="button" data-action="close">取消</button><button class="primary">发送</button></div>`
 form.onsubmit=async e=>{
  e.preventDefault()
  form.querySelector('.primary').disabled=true
  try{
   await api('sms',Object.fromEntries(new FormData(form)))
   $('dialog').close()
   toast('短信已提交')
   await refresh(true)
  }catch(err){
   if(signed){
    form.querySelector('.error').textContent=err.message
    form.querySelector('.primary').disabled=false
   }
  }
 }
 $('dialog').showModal()
}
function thresholdForm(){
 const form=$('#editor')
 const fields=[['free','动态 IPv4 可用比例低于（%）',99],['setup','近一分钟接入建链失败达到（次）',1000000],['expired','近一分钟下行缓存过期达到（包）',1000000]]
 form.innerHTML=`<h2>告警阈值</h2><p>对当前管理进程生效，重启后恢复默认值。计数按可用采样窗口计算。</p>
 ${fields.map(([key,label,max])=>`<label class="setting">${label}<input name="${key}" value="${state.limits[key]}" type="number" required min="1" max="${max}"></label>`).join('')}
 <div class="error"></div><div class="row"><span class="spacer"></span><button type="button" data-action="close">取消</button><button class="primary">保存阈值</button></div>`
 form.onsubmit=async e=>{
  e.preventDefault()
  try{
   state.limits=await api('limits',Object.fromEntries(new FormData(form)))
   $('dialog').close()
   toast('阈值已保存，下次采样时生效')
  }catch(err){if(signed)form.querySelector('.error').textContent=err.message}
 }
 $('dialog').showModal()
}
function editor(action,id){
 const row=subscribers.find(r=>r.imsi===id)||{}
 const edit=action==='edit',remove=action==='delete'
 const field=(name,title,value='',attr='')=>`<label>${title}<input name="${name}" value="${esc(value)}" ${attr}></label>`
 const select=(name,title,options,value)=>`<label>${title}<select name="${name}">${options.map(([v,l])=>`<option value="${v}" ${v===value?'selected':''}>${l}</option>`).join('')}</select></label>`
 const secret='type="password" autocomplete="new-password" maxlength="32" '+(edit?'placeholder="留空保留原值"':'required placeholder="32 位十六进制"')
 const [ulDefault,dlDefault]=(row.ambr||'0:0').split(':')
 const form=$('#editor')
 form.innerHTML=`<div class="row"><h2>${remove?'删除':edit?'编辑':'新增'}签约用户</h2><div class="spacer"></div><button type="button" class="plain" data-action="close">${icon('close')}</button></div>
 ${remove?'<p>确定删除 '+esc(row.name)+'（'+esc(id)+'）的签约记录？若终端在线将同时强制下线，此操作无法撤销。</p>':`
 <div class="formGrid">
 ${field('name','用户名称',row.name,'required maxlength="48"')}
 ${field('imsi','IMSI',row.imsi,'required pattern="[0-9]{15}" maxlength="15" placeholder="15 位数字" '+(edit?'readonly':''))}
 ${field('msisdn','IMS 号码 (MSISDN)',row.msisdn||'','pattern="\\+?[0-9]{5,15}" maxlength="16" placeholder="如 8613900000101（VoLTE/VoNR 与短信）"')}
 ${select('auth','鉴权算法',[['mil','MILENAGE'],['xor','XOR']],row.auth)}
 ${select('op_type','OP 类型',[['opc','OPc'],['op','OP']],row.op_type)}
 ${field('key','Ki','',secret)}${field('op','OP / OPc','',secret)}
 ${field('amf','AMF',row.amf||'8000','required maxlength="4"')}
 ${field('qci','默认承载 QCI / 5QI',row.qci||'7','type="number" min="1" max="255" required')}
 ${edit?field('sqn','重置 SQN（可选）','','pattern="[0-9a-fA-F]{12}" maxlength="12" placeholder="留空保留当前 SQN"'):field('sqn','初始 SQN','000000000000','required pattern="[0-9a-fA-F]{12}" maxlength="12"')}
 ${field('slice_sst','默认 5G 切片 SST',row.slice_sst||'1','type="number" min="1" max="255" required')}
 ${field('slice_sd','默认 5G 切片 SD（可选）',row.slice_sd||'','pattern="[0-9a-fA-F]{6}" maxlength="6" placeholder="留空或 6 位十六进制"')}
 ${select('enabled','签约状态',[['1','启用（允许附着）'],['0','停用（拒绝接入并下线）']],row.enabled==='0'?'0':'1')}
 ${field('allowed_apns','允许 DNN / APN 白名单',row.allowed_apns||'*','placeholder="* 或 internet;ims;iot"')}
 ${field('allowed_tacs','允许 TAC 白名单',row.allowed_tacs||'*','placeholder="* 或 301;302;0x0007"')}
 ${field('ambr_ul','上行 AMBR (kbps)',ulDefault||'0','type="number" min="0" max="10000000"')}
 ${field('ambr_dl','下行 AMBR (kbps)',dlDefault||'0','type="number" min="0" max="10000000"')}
 ${select('allocation','UE IP 分配',[['dynamic','动态分配'],['static','静态分配']],row.ip&&row.ip!=='dynamic'?'static':'dynamic')}
 ${field('ip','静态 IP',row.ip==='dynamic'?'':row.ip,'placeholder="IPv4、IPv6 或 IPv4,IPv6"')}
 <label class="wide">额外 5G 切片<textarea name="extra_slices" maxlength="240" placeholder="SST|SD，多项用分号分隔，例如 2|aabbcc;3|">${esc(row.extra_slices||'')}</textarea></label>
 <label class="wide">按 DNN 的会话 QoS<textarea name="sessions" maxlength="800" placeholder="SST|SD|DNN|QCI|ARP|上行kbps|下行kbps，例如 1|010203|internet|9|8|512|1024">${esc(row.sessions||'')}</textarea></label>
 <label class="wide">PCC 规则<textarea name="pcc_rules" maxlength="1600" placeholder="SST|SD|DNN|规则ID|QCI|优先级|流描述，例如 1|010203|internet|allow-all|9|10|permit out ip from any to assigned">${esc(row.pcc_rules||'')}</textarea></label>
 <label class="wide">IMS IFC<textarea name="ifc" maxlength="1600" placeholder="优先级|应用服务器|默认处理|SIP方法，例如 10|sip:as.ims.example:6060|0|INVITE">${esc(row.ifc||'')}</textarea></label>
 <small class="wide">默认 SGi 子网 ${state.net} · 网关 ${state.gateway} · 多个 APN / TAC 请以分号 ; 分隔（* 表示不限）。额外切片、DNN QoS、PCC、IFC 留空时沿用上面的默认切片与统一 QCI/AMBR。</small></div>`}
 <div class="error"></div><div class="row"><div class="spacer"></div><button type="button" data-action="close">取消</button><button class="primary" style="${remove?'background:#d43549;border-color:#d43549':''}">${remove?'确认删除':'保存'}</button></div>`
 if(!remove){
  const {allocation,ip}=form.elements
  allocation.onchange=()=>{
   ip.parentElement.hidden=allocation.value==='dynamic'
   ip.required=!ip.parentElement.hidden
  }
  allocation.onchange()
 }
 form.onsubmit=async e=>{
  e.preventDefault()
  const data=Object.fromEntries(new FormData(form))
  if(!remove){
   if(data.allocation==='dynamic')data.ip='dynamic'
   delete data.allocation
   data.ambr=`${data.ambr_ul||'0'}:${data.ambr_dl||'0'}`
   delete data.ambr_ul
   delete data.ambr_dl
  }
  form.querySelector('.primary').disabled=true
  try{
   await api('subscribers',{...data,action,imsi:id||data.imsi})
   $('dialog').close()
   toast(remove?'已删除签约用户':'签约信息已保存')
   await refresh(true)
  }catch(err){
   if(signed){
    form.querySelector('.error').textContent=err.message
    form.querySelector('.primary').disabled=false
   }
  }
 }
 $('dialog').showModal()
}
$('dialog').addEventListener('cancel',e=>{if(forcedPassword)e.preventDefault()})
$('dialog').onclose=()=>$('#editor').replaceChildren()
document.addEventListener('click',async e=>{
 const target=e.target.closest('[data-page],[data-action]')
 if(!e.target.closest('aside,#menu'))$('aside').classList.remove('open')
 if(!target)return
 const {page:dest,action,id,op}=target.dataset
 if(dest!=null)return navigate(Number(dest))
 try{
  switch(action){
   case 'logout':await api('logout',{});showLogin();break
   case 'password':passwordForm();break
   case 'restart_epc':restartForm();break
   case 'config_tab':
    rememberConfigForm()
    configTab=id
    configView()
    break
   case 'status_rat':
    statusRat=statusRat===id?'':id
    if(!page)overview(state)
    break
   case 'menu':$('aside').classList.toggle('open');break
   case 'refresh':await refresh(true);break
   case 'export':downloadCSV();break
   case 'limits':thresholdForm();break
   case 'sms_send':smsForm();break
   case 'clear':navigate(page);break
   case 'base':navigate(2,{base:id,label:ranLabel(id)});break
   case 'profile':profile(id);break
   case 'contract':$('dialog').close();navigate(1,{imsi:id,label:'IMSI '+id});break
   case 'ack':await api('ack',{id});await refresh();break
   case 'prev':cursor--;render();break
   case 'next':cursor++;render();break
   case 'add':case 'edit':case 'delete':editor(action,id);break
   case 'user_add':case 'user_edit':case 'user_pass':case 'user_delete':userEditor(action,id);break
   case 'user_toggle':
    webUsers=await api('users',{action:'toggle',user:id})
    toast('已更新登录账号状态 ('+id+')')
    await refresh(true)
    break
   case 'toggle_sub':
    await api('subscribers',{action:'toggle',imsi:id})
    toast('已更新签约状态 ('+id+')')
    await refresh(true)
    break
   case 'ue_op':await runUeOp(op,id,false);break
   case 'modal_ue_op':await runUeOp(op,id,true);break
   case 'close':$('dialog').close();break
  }
 }catch(err){toast(err.message)}
})
api('session').then(s=>{
 if(s.signed)return enter()
 showLogin()
}).catch(()=>{showLogin();toast('无法连接管理服务')})
setInterval(()=>{if(signed&&!document.hidden&&!$('dialog').open&&!$('#range:focus')&&!$('#statusRat:focus')&&!$('#rateRat:focus'))refresh()},3000)
