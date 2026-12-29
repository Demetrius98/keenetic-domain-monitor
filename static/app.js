'use strict';
const $=id=>document.getElementById(id), $$=q=>Array.from(document.querySelectorAll(q));
const e=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const title={up:'Доступен',ok:'Успешно',unknown:'Нет ответа',skip:'Пропущено',waiting:'Ожидание',down:'Недоступен',fail:'Ошибка',partial:'Частично',paused:'На паузе',empty:'Нет записи',error:'Ошибка',warn:'Внимание',truncated:'Неполный ответ'};
const dt=t=>t?new Date(t*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}):'—';
const clock=t=>t?new Date(t*1000).toLocaleTimeString('ru-RU'):'—';
const size=n=>n>=1048576?(n/1048576).toFixed(1)+' МБ':n?Math.ceil(n/1024)+' КБ':'—';
const duration=n=>n>=86400?Math.floor(n/86400)+' д '+Math.floor(n%86400/3600)+' ч':n>=3600?Math.floor(n/3600)+' ч '+Math.floor(n%3600/60)+' мин':n>=60?Math.floor(n/60)+' мин':n+' с';
const rate=(good,n)=>n?(100*good/n).toFixed(1).replace('.0','')+'%':'—';
const val=x=>x==null?'—':x+' мс';
const btn=(a,s,v='',cls='secondary')=>`<button type="button" class="${cls}" data-a="${a}" data-v="${e(v)}">${s}</button>`;
const field=(name,label,value,type='text',extra='')=>`<label>${label}<input type="${type}" name="${name}" value="${e(value)}" ${extra}></label>`;
const number=(n,l,v,min,max)=>field(n,l,v,'number',`required min="${min}" max="${max}"`);
const toggle=(n,l,v)=>`<label class="toggle"><input type="checkbox" name="${n}" ${v?'checked':''}>${l}</label>`;
const timefield=x=>('0'+Math.floor(x/60)).slice(-2)+':'+('0'+x%60).slice(-2);
const minutes=v=>+v.split(':')[0]*60+ +v.split(':')[1];
const activeDays=c=>c?.retention_grace?.previous_days??c?.days;
const current=n=>data.sites.find(r=>r.target.name===n);
let data,view='sites',stream,chart,active='',selPeriod=86400,pulse,updating=false,editing=false,timer,refreshTimer;
const setTheme=v=>{document.documentElement.classList.toggle('dark',v==='dark');$('theme').textContent=v==='dark'?'☀':'☾';localStorage.setItem('dmtheme',v)};
setTheme(localStorage.getItem('dmtheme')||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light'));
function message(s){if($('sheet').open&&$('error')){$('error').textContent=s;return}clearTimeout(timer);$('toast').hidden=false;$('toast').textContent=s;timer=setTimeout(()=>$('toast').hidden=true,5200)}
function auth(ok){$('signin').hidden=ok;document.querySelector('main').hidden=!ok;$('tabs').hidden=$('exit').hidden=!ok;
 if(!ok){$('groupDialog').close();groupOwner=null;$('group').replaceChildren(new Option('Все группы',''));delete $('group').dataset.list;clearPlots();stream?.close();stream=null;clearInterval(pulse);$('sheet').close();$('login').reset();$('config').innerHTML='';view='sites';editing=false;data=null;eventBack=[];eventPage=null;pref='general';line=[];lineStamp=0;clearTimeout(refreshTimer);previousRows='';$('rows').replaceChildren();$('eventList').replaceChildren();$('panel').replaceChildren()}}
async function call(action,x={}){
 const r=await fetch('/api',{method:'POST',headers:{'content-type':'application/json','X-Monitor':'1'},body:JSON.stringify({action,...x})});
 if(r.status===401){auth(false);throw Error('Войдите в панель')}
 const b=await r.json().catch(()=>({}));if(!r.ok)throw Error(b.error||'Не удалось выполнить запрос');return b;
}
$('login').onsubmit=async ev=>{ev.preventDefault();const form=ev.target;const b=form.querySelector('button');b.disabled=true;
try{const r=await fetch('/login',{method:'POST',headers:{'content-type':'application/json','X-Monitor':'1'},body:JSON.stringify({username:form.elements.username.value.trim(),password:form.elements.password.value})});form.password.value='';if(!r.ok)throw Error(r.status===429?'Подождите пять минут перед повторным входом':'Проверьте логин и пароль монитора');$('loginError').textContent='';await refresh()}catch(x){$('loginError').textContent=x.message}finally{b.disabled=false}};
async function refresh(){
 if(updating)return;updating=true;
 try{
 const previousDays=activeDays(data?.settings);
 data=await call('status');
 if(activeDays(data.settings)<previousDays){clearPlots();line=[];lineStamp=0;eventBack=[];eventPage=null}
 auth(true);if(!stream){
 if(location.hash==='#metrics')view='metrics';
 if(location.hash==='#updates'){view='options';pref='updates'}
 stream=new EventSource('/updates');stream.onmessage=()=>{clearTimeout(refreshTimer);refreshTimer=setTimeout(refresh,350)};
 pulse=setInterval(()=>{if(!document.hidden)refresh()},15000)}
 render();if(active&&$('sheet').open&&current(active)&&$('historyChart')&&$('historyChart').dataset.ts!==String(current(active).last?.ts))await showDetails(active);
 }catch(err){if(!data)auth(false);else $('sync').textContent='Связь с монитором потеряна · повторяем запрос'}finally{updating=false}
}
function bars(rows,period,count=36){
 const slots=Array.from({length:count},()=>[]),start=data.ts-period;
 for(const [t,s]of rows){let i=Math.floor(count*(t-start)/period);if(i>=0)slots[Math.min(count-1,i)].push(s)}
 return `<div class="bars">${slots.map((r,i)=>{const s=r.includes('down')?'down':r.includes('partial')?'partial':r.length?'up':'unknown';return `<i class="${s}" title="${dt(start+i*period/count)} · ${r.length?title[s]:'Нет данных'}"></i>`}).join('')}</div>`
}
let line=[],lineStamp=0;
async function renderLine(){
 if(data.ts-lineStamp>=55||!lineStamp){line=await call('line');if(!data)return;lineStamp=data.ts}
 if($('netline'))$('netline').innerHTML=bars(line,86400,40)+'<small>Интернет за 24 часа ↗</small>'
}
function render(){
 for(const v of ['sites','events','metrics','options'])$(v).hidden=v!==view;
 $$('#tabs button').forEach(b=>b.classList.toggle('selected',b.dataset.v===view));
 const {internet:net,resources:m,sites,ts,settings:c}=data;
 $('foot').textContent=`Хранение до ${activeDays(c)} дн.${c.retention_grace?' · Запланировано сокращение до '+c.days+' дн.':''} · Время работы ${duration(m.uptime||0)}`;
 if(view==='metrics'){showUsage();return}
 if(view==='options'){if(!editing){settings();editing=true}else if(pref==='updates')showUpdates();syncRetention(c);return}
 if(view==='events'){showEvents();return}
 $('sync').textContent=`${data.preview?'Локальная проверка':'Keenetic · Entware'}   /   ${clock(ts)}`;
 $('period').textContent='Интервал · '+duration(c.interval);
 $('stats').innerHTML=[['Всего доменов','', '◎'],['Доступны','up','✓'],['Частично','partial','≈'],['Недоступны','down','!']].map(([l,k,icon])=>`<div class="card stat"><div><span>${l}</span><strong>${sites.filter(r=>!k||state(r)===k).length}</strong></div><i class="sig ${k}">${icon}</i></div>`).join('');
 $('vitals').innerHTML=`<div><small>Интернет</small><strong class="${net.status}"><i class="dot"></i>${internetTitle(net.status)}</strong><small>${(net.points||[]).filter(t=>t.status==='ok').length} из 2 точек · ${clock(net.ts)}</small></div><button data-a="line" id="netline"></button>${[['CPU',m.proc?(m.cpu??0).toFixed(1)+'%':'—'],['RAM',size(m.ram)],['На диске',size(m.disk)]].map(([k,v])=>`<div class="metric"><small>${k}</small><strong>${v}</strong></div>`).join('')}`;
 renderLine().catch(()=>{});
 fillGroupFilter();
 table()
}
let groupOwner=null;
function groupOptions(selected,filter=false){
 const names=[...new Set([...(data.groups||[]),...data.sites.map(s=>s.target.group)].filter(Boolean))];
 names.sort((a,b)=>a.localeCompare(b,'ru',{numeric:true}));
 const pairs=[...(filter?[['','Все группы']]:[]),['g:','Без группы'],...names.map(n=>['g:'+n,n])];
 return pairs.map(([v,label])=>`<option value="${e(v)}" ${v===selected?'selected':''}>${e(label)}</option>`).join('')+'<option value="new">Новая группа</option>';
}
function groupPicker(name){
 const selected='g:'+name;
 return `<label>Группа<select name="group" data-group-picker data-current="${e(selected)}">${groupOptions(selected)}</select></label>`
}
function fillGroupFilter(){
 const picker=$('group'), value=picker.value;
 const key=JSON.stringify(data.groups);
 if(picker.dataset.list===key)return;
 picker.innerHTML=groupOptions(value,true);
 picker.dataset.list=key;
 picker.dataset.current=picker.value;
}
document.addEventListener('change',ev=>{
 const picker=ev.target.closest('select[data-group-picker]');
 if(!picker)return;
 if(picker.value==='new'){
  picker.value=picker.dataset.current||'';
  groupOwner=picker;
  $('groupForm').reset();$('groupError').textContent='';
  $('groupDialog').showModal();
  return
 }
 picker.dataset.current=picker.value;
 if(picker===$('group'))table()
});
$('groupDialog').oncancel=ev=>{if($('groupForm').hasAttribute('aria-busy'))ev.preventDefault()};
$('groupDialog').onclose=()=>{groupOwner?.focus();groupOwner=null};
$('groupForm').onsubmit=async ev=>{
 ev.preventDefault();ev.stopPropagation();
 const form=ev.target,picker=groupOwner;
 if(!picker||form.hasAttribute('aria-busy'))return;
 const name=form.elements.groupName.value.trim();
 if(!name){$('groupError').textContent='Введите название группы';return}
 const lock=on=>{form.toggleAttribute('aria-busy',on);for(const ctrl of form.elements)ctrl.disabled=on};
 lock(true);
 try{
  await call('create_group',{name});
  if(!data)return;
  data.groups=[...new Set([...data.groups,name])];
  fillGroupFilter();
  const value='g:'+name;
  picker.innerHTML=groupOptions(value,picker===$('group'));
  picker.dataset.current=value;
  $('groupDialog').close();
  if(picker===$('group')){table();message('Группа создана. Теперь в неё можно добавить домены.')}
 }catch(err){$('groupError').textContent=err.message}
 finally{lock(false)}
};
function state(r){return !r.target.enabled?'paused':r.last?.state||'waiting'}
function mark(s,text){return `<span class="mark ${s}" title="${e(text||title[s])}" aria-label="${e(title[s])}">${({ok:'✓',up:'✓',warn:'!',partial:'!',fail:'×',error:'×',down:'×',unknown:'?',truncated:'~'})[s]||'–'}</span>`}
function signal(s,key){
 if(!s)return '—';
 const tests=key==='dns'?s.dns.filter(x=>x.server.startsWith('Keenetic')&&x.status!=='empty'):Object.entries(s.tests).filter(([k])=>k.slice(0,-1)===key).map(([k,v])=>v);
 const ok=tests.filter(x=>x.status==='ok').length;
 if(!tests.length)return '—';
 const status=ok===tests.length?'ok':ok?'warn':tests[0].status;
 return mark(status,tests.map(x=>x.detail).join(' · '))
}
function mailIcon(r){
 const name=e(r.target.name), enabled=r.notify_down;
 const state=!enabled?'off':data.settings.mail.enabled?'on':'idle';
 const status={on:'Письма о сбоях включены',off:'Письма о сбоях отключены',idle:'Домен выбран, общая отправка почты выключена'}[state];
 const icon=enabled
  ? '<rect x="2.5" y="4.5" width="19" height="15" rx="2.5"/><path d="m3.5 6 7.3 5.6a2 2 0 0 0 2.4 0L20.5 6"/>'
  : '<path d="M8 4.5h11a2.5 2.5 0 0 1 2.5 2.5v10M16 19.5H5A2.5 2.5 0 0 1 2.5 17V7m1-1 6 4.6m4.5.4 6.5-5M2 2l20 20"/>';
 return `<button type="button" class="mail-icon ${state}" data-a="domain-mail" data-v="${name}" aria-label="Настройки уведомлений ${name}. ${status}" title="${status}. Настроить" aria-haspopup="dialog"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icon}</svg></button>`
}

// Chart data is requested only for the active tab or an expanded domain.
const stepLabel=s=>s%3600===0?s/3600+' ч':duration(s);
const periods=[[3600,'Час'],[86400,'Сутки'],[604800,'Неделя'],[2592000,'Месяц'],[31536000,'Год']];
const chartRows=new Map();
const usage={period:3600,stamp:null,plots:[],seq:0,history:null,busy:false};
const fmtNum=(v,places=2)=>v.toLocaleString('ru-RU',{maximumFractionDigits:places});
const displayValue=(v,unit)=>v==null?'—':fmtNum(v,unit==='мс'?0:2)+' '+unit;
const mib=1048576;
function removePlots(owner){
 for(const dispose of owner.plots)dispose();
 owner.plots=[];
}
function clearPlots(){
 resetConnectivity();
 removePlots(usage);usage.seq++;usage.history=null;usage.stamp=null;usage.busy=false;
 $('usageGrid').replaceChildren();$('usageNote').textContent='';
 chartRows.forEach(removePlots);chartRows.clear();previousRows='';
}
function plotTime(t,span){
 if(span<600)return clock(t);
 if(span>=86400&&span<=604800)return new Date(t*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}).replace(', ','\n');
 const opts=span>604800?{day:'2-digit',month:'2-digit'}:{hour:'2-digit',minute:'2-digit'};
 return new Date(t*1000).toLocaleString('ru-RU',opts)
}
function linePlot(owner,host,rows,key,unit,divisor,color,step,empty){
 const x=[],y=[];
 let last;
 for(const row of rows){
  if(last!=null && row[0]-last>step*2.25){x.push((last+row[0])/2);y.push(null)}
  last=row[0];x.push(last);y.push(row[key]==null?null:row[key]/divisor);
 }
 const first=y.findIndex(v=>v!=null);
 if(first<0){host.innerHTML=`<div class="plot-empty">${e(empty)}</div>`;return}
 host.innerHTML='<div class="plot-canvas"></div><div class="plot-read"></div>';
 const wrap=host.firstElementChild,read=host.lastElementChild;
 const css=getComputedStyle(document.documentElement);
 const stroke=css.getPropertyValue('--sub').trim(),grid={stroke:css.getPropertyValue('--line').trim()};
 const span=x.at(-1)-x[0];
 const pad=span?Math.max(1,span*.017):30;
 const label=i=>{read.textContent=i==null?'':dt(x[i])+' · '+displayValue(y[i],unit)};
 const latest=y.findLastIndex(v=>v!=null);
 const size=()=>({width:Math.max(160,wrap.clientWidth),height:155});
 const plot=new uPlot({
  ...size(),legend:{show:false},padding:[12,15,2,0],
  scales:{x:{range:[x[0]-pad,x.at(-1)+pad]},y:{range:(u,min,max)=>{
   const p=Math.max(unit==='мс'?1:.02, (max-min)*.18,max*.02);
   return [unit==='%'?0:Math.max(0,min-p),Math.max(p,max+p)]
  }}},
  cursor:{drag:{x:false,y:false},y:false},
  hooks:{setCursor:[u=>label(u.cursor.idx??latest)]},
  axes:[{stroke,grid,space:72,size:span>=86400&&span<=604800?40:30,values:(u,ticks)=>ticks.map(t=>plotTime(t,span))},
        {stroke,grid,space:32,size:55,values:(u,v)=>v.map(n=>fmtNum(n,3))}],
  series:[{}, {label:unit,stroke:color,width:2,fill:color+'16',spanGaps:false,
    points:{size:5,show:y.length<46,filter:()=>{
     if(y.length<46)return null;
     const idx=[];for(let i=0;i<y.length;i++)if(y[i]!=null&&y[i-1]==null&&y[i+1]==null)idx.push(i);
     return idx.length?idx:null
    }}}]
 },[x,y],wrap);
 label(latest);
 const observer=new ResizeObserver(()=>{if(wrap.clientWidth&&wrap.clientWidth!==plot.width)plot.setSize(size())});
 observer.observe(wrap);
 owner.plots.push(()=>{observer.disconnect();plot.destroy()})
}
const usageKinds=[
 ['cpu','Процессор','CPU','%',1,'#17af93','100 % соответствует одному ядру.'],
 ['ram','Оперативная память','RAM','МБ',mib,'#5787ef','Резидентная память процесса (RSS).'],
 ['disk','Место на диске','Диск','МБ',mib,'#ba83ef','Программа, база данных и файлы монитора.']
];
function usageValue(i){
 const m=data.resources||{},[key,,,unit,scale]=usageKinds[i];
 return m[key]==null||(!m.proc&&i!==2)?'—':displayValue(m[key]/scale,unit)
}
function drawUsage(){
 const h=usage.history;
 removePlots(usage);
 $('usageGrid').innerHTML=usageKinds.map(([key,name,abbr,unit,scale,color,desc],i)=>{
  const stat=arr=>displayValue(arr?.[i]==null?null:arr[i]/scale,unit);
  return `<article class="card usage-card" aria-label="${name}">
   <div class="usage-top"><div><h2><i class="metric-dot" style="background:${color}"></i>${name} ${i===2?'':'· '+abbr}</h2>
   <strong id="now-${key}">${usageValue(i)}</strong></div>
   <div class="usage-stats"><div><small>Среднее</small><b>${stat(h?.avg)}</b></div><div><small>Пик</small><b>${stat(h?.peak)}</b></div></div></div>
   <div class="plot-host" id="plot-${key}" role="img" aria-label="График · ${name}, ${unit}"></div>
   <small>${desc}</small></article>`
 }).join('');
 for(const [i,[key,,,unit,scale,color]] of usageKinds.entries()){
  linePlot(usage,$('plot-'+key),h?.rows||[],i+1,unit,scale,color,h?.bucket||60,
   h?(h.samples?'Нет измерений за этот период':'Ожидается первый замер'):'Загрузка…')
 }
 $('usageNote').textContent=h?'Замеров ресурсов приложения — '+h.samples.toLocaleString('ru-RU')+'. '+(h.bucket>60?'На графиках показано среднее за '+stepLabel(h.bucket)+'. ':'')+'История записывается раз в минуту. Пик рассчитан по всем замерам.':'Загрузка истории…'
}

const connectivity={stamp:null,seq:0,busy:false};
function resetConnectivity(){
 connectivity.seq++;connectivity.stamp=null;connectivity.busy=false;
 $('netHistory').replaceChildren();
 $('netRate').textContent=$('netTotal').textContent='—';
 $('netNow').textContent='Ожидание';$('netPoints').textContent='';
}
function internetTitle(status){
 return ({up:'Есть связь',partial:'Частичный сбой',down:'Нет ответа'})[status]||'Ожидание'
}
function rangeTime(t,span){return span>=31536000?new Date(t*1000).toLocaleDateString('ru-RU'):dt(t)}
function renderConnectivity(h){
 const host=$('netHistory');
 const [up,partial,down]=h.totals;
 const total=up+partial+down;
 const percent=total?(up+partial)*100/total:null;
 $('netRate').textContent=!total?'—':(down&&percent>99.99?'>99,99':fmtNum(percent))+' %';
 $('netTotal').textContent=total.toLocaleString('ru-RU');
 if(!total){
  host.innerHTML='<div class="plot-empty">За этот период нет проверок интернета.</div>';return
 }
 const items=[['up','Есть связь',up],['partial','Частично',partial],['down','Нет связи',down],['unknown','Нет замеров',null]];
 host.innerHTML='<div class="status-stats">'+items.map(([cls,label,n])=>`<span><i class="dot ${cls}"></i>${label} <b>${n==null?'':n.toLocaleString('ru-RU')}</b></span>`).join('')+'</div>';
 const bins=h.bins.map(([a,b,c])=>[0,a,b,c]);
 const step=(h.end-h.start)/bins.length;
 const describe=i=>{
  const [,a,b,c]=bins[i],start=h.start+i*step;
  const when=rangeTime(start,h.end-h.start)+' — '+rangeTime(start+step,h.end-h.start);
  if(a+b+c===1)return when+' · '+(a?'Обе точки ответили':b?'Ответила одна точка':'Обе точки не ответили');
  return when+' · '+(a+b+c?'Есть связь '+a+' · Частично '+b+' · Нет связи '+c:'Нет замеров')
 };
 drawTimeline(host,bins,describe,'Доступность интернета по времени',h.start,h.end)
}
function showConnectivity(){
 const net=data.internet||{},stamp=net.ts||0;
 $('netNow').className=net.status||'waiting';
 $('netNow').innerHTML='<i class="dot"></i>'+internetTitle(net.status);
 $('netPoints').textContent=net.points?.length?net.points.filter(p=>p.status==='ok').length+' из '+net.points.length+' точек · '+clock(stamp):'Ожидается проверка';
 if(connectivity.busy||connectivity.stamp===stamp)return;
 const seq=++connectivity.seq;
 connectivity.busy=true;
 if(!$('netHistory').childElementCount)$('netHistory').innerHTML='<div class="plot-empty">Загрузка истории…</div>';
 call('availability',{period:usage.period}).then(h=>{
  if(seq!==connectivity.seq||!data)return;
  renderConnectivity(h);
  connectivity.stamp=stamp;
  if((data.internet?.ts||0)!==stamp){connectivity.busy=false;showConnectivity()}
 }).catch(err=>{
  if(seq!==connectivity.seq)return;
  $('netHistory').textContent='Не удалось загрузить историю. '+err.message;
  $('netRate').textContent=$('netTotal').textContent='—'
 }).finally(()=>{if(seq===connectivity.seq)connectivity.busy=false})
}

function showUsage(){
 showConnectivity();
 const m=data.resources||{};
 $('usageStamp').textContent='Domain Monitor · '+clock(m.ts||data.ts);
 $$('#usagePeriods button').forEach(b=>{const on=+b.dataset.v===usage.period;b.classList.toggle('selected',on);b.setAttribute('aria-pressed',String(on))});
 if(!$('usageGrid').childElementCount)drawUsage();
 usageKinds.forEach(([key],i)=>{$('now-'+key).textContent=usageValue(i)});
 const stamp=m.recorded||0;
 if(usage.busy||usage.stamp===stamp)return;
 const seq=++usage.seq;
 usage.busy=true;
 call('metrics',{period:usage.period}).then(h=>{
  if(seq!==usage.seq||!data)return;
  usage.history=h;usage.stamp=stamp;drawUsage()
 }).catch(err=>{if(seq===usage.seq)$('usageNote').textContent='Не удалось загрузить историю. '+err.message})
 .finally(()=>{if(seq===usage.seq)usage.busy=false})
}

function chartButton(name,key,value){
 const label=key==='https'?'HTTPS':'TTFB';
 const on=!!chartRows.get(name)?.[key];
 return `<button class="chart-trigger" aria-label="График ${label} · ${e(name)}" title="${on?'Свернуть':'Раскрыть'} график ${label}" aria-expanded="${on}" data-a="expand-${key}" data-v="${e(name)}">${value}<svg viewBox="0 0 12 12" width="11" height="11" fill="none" aria-hidden="true"><path d="m2 4 4 4 4-4" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/></svg></button>`
}
function toggleWeb(name,key){
 let panel=chartRows.get(name);
 if(!panel){
  panel={name,https:false,ttfb:false,period:86400,plots:[],seq:0,stamp:null,history:null,dirty:true};
  chartRows.set(name,panel)
 }
 panel[key]=!panel[key];panel.dirty=true;
 if(!panel.https&&!panel.ttfb){removePlots(panel);chartRows.delete(name)}
 table();
 const button=$$('#rows button[data-a="expand-'+key+'"]').find(b=>b.dataset.v===name);
 button?.focus({preventScroll:true})
}
function statusStats(counts){
 const [none,ok,part,bad]=counts;
 return [['up','Доступен',ok],['partial','Частично',part],['down','Недоступен',bad],['unknown','Нет данных',none]]
  .map(([c,l,n])=>`<span><i class="dot ${c}"></i>${l} <b>${n}</b></span>`).join('')
}
function httpsPlot(host,h,interval){
 const [none,ok,part,bad]=h.counts;
 const total=ok+part+bad;
 host.innerHTML=`<div class="web-title"><h3>Доступность HTTPS</h3><b>Успешно ${rate(ok,total)}</b></div>
 <div class="status-stats">${statusStats(h.counts)}</div>`;
 if(!total){
  host.innerHTML+='<div class="plot-empty">Нет результатов HTTPS за выбранный период</div>';return
 }
 const start=h.rows[0][0],end=h.rows.at(-1)[0],step=Math.max(h.bucket,interval);
 const count=Math.min(90,Math.max(1,Math.round((end-start)/step)+1));
 const bins=Array.from({length:count},()=>[0,0,0,0]);
 for(const [t,,values] of h.rows){
  const ix=Math.round((t-start)/Math.max(1,end-start)*(count-1));
  values.forEach((n,j)=>bins[ix][j]+=n)
 }
 const describe=i=>{
  const [a,b,c,d]=bins[i];
  const when=count===1?dt(start):dt(start+Math.max(0,i-.5)*(end-start)/(count-1))+' — '+dt(start+Math.min(count-1,i+.5)*(end-start)/(count-1));
  return when+' · '+(a+b+c+d?'Доступен '+b+' · Частично '+c+' · Недоступен '+d+' · Нет данных '+a:'Нет проверок')
 };
 drawTimeline(host,bins,describe,'Проверки HTTPS по времени',start,end,
  'Частично — ответ 4xx или разные результаты IPv4 и IPv6. Серые участки не входят в процент успешных проверок.')
}
function drawTimeline(host,bins,describe,label,start,end,note=''){
 const count=bins.length;
 const cols=bins.map(([a,b,c,d],i)=>{
  const parts=[['up',b],['partial',c],['down',d],['unknown',a||(!b&&!c&&!d?1:0)]];
  return `<div class="https-bin" data-bin="${i}" title="${describe(i)}">${parts.filter(([,n])=>n).map(([cls,n])=>`<i class="${cls}" style="flex-grow:${n}"></i>`).join('')}</div>`
 }).join('');
 host.innerHTML+=`<div class="https-graph" tabindex="0" role="slider" aria-label="${e(label)}" aria-valuemin="1" aria-valuemax="${count}">${cols}</div>
 <div class="range"><span>${rangeTime(start,end-start)}</span><span>${end===start?'':rangeTime(end,end-start)}</span></div><div class="plot-read"></div>
 ${note?`<small>${e(note)}</small>`:''}`;
 const graph=host.querySelector('.https-graph'),read=host.querySelector('.plot-read');
 let index=bins.findLastIndex(([,b,c,d])=>b+c+d>0);
 if(index<0)index=count-1;
 function select(i){
  index=Math.max(0,Math.min(count-1,i));read.textContent=describe(index);
  graph.setAttribute('aria-valuenow',index+1);graph.setAttribute('aria-valuetext',read.textContent);
  graph.querySelector('.hover')?.classList.remove('hover');graph.children[index].classList.add('hover')
 }
 graph.onpointermove=graph.onpointerdown=ev=>{
  const rect=graph.getBoundingClientRect();
  if(rect.width)select(Math.floor((ev.clientX-rect.left)*count/rect.width))
 };
 graph.onkeydown=ev=>{if(['ArrowLeft','ArrowRight'].includes(ev.key)){ev.preventDefault();select(index+(ev.key==='ArrowLeft'?-1:1))}};
 select(index)
}
function drawWeb(p){
 const h=p.history,host=p.element.firstElementChild;
 p.dirty=false;removePlots(p);
 const options=periods.map(([sec,l])=>`<option value="${sec}" ${sec===p.period?'selected':''}>${l}</option>`).join('');
 host.innerHTML=`<div class="web-body"><div class="web-head"><b>${e(p.name)}</b>
 <select aria-label="Период графиков ${e(p.name)}">${options}</select>
 <button title="Свернуть графики" aria-label="Свернуть графики ${e(p.name)}" data-a="close-web" data-v="${e(p.name)}">✕</button></div>
 ${h?'':'<div class="plot-empty" role="status">'+e(p.error||'Загрузка…')+'</div>'}
 ${h&&p.https?'<section class="web-https"></section>':''}
 ${h&&p.ttfb?`<section class="web-ttfb"><div class="web-title"><h3>Время до первого байта · TTFB</h3><b>Среднее ${displayValue(h.avg,'мс')} · Пик ${displayValue(h.peak,'мс')}</b></div><div class="plot-host" role="img" aria-label="TTFB в миллисекундах"></div>
 <small>Время до получения заголовков с учётом соединения. ${h.bucket>60?'Среднее за '+stepLabel(h.bucket)+'. ':''}Пропуски означают отсутствие замера.</small></section>`:''}
 </div>`;
 host.querySelector('select').onchange=ev=>{
  p.period=+ev.target.value;p.seq++;p.history=null;p.busy=false;p.dirty=true;p.error='';updateWeb(p)
 };
 if(!h)return;
 const step=current(p.name).target.interval||data.settings.interval;
 if(p.https)httpsPlot(host.querySelector('.web-https'),h,step);
 if(p.ttfb)linePlot(p,host.querySelector('.plot-host'),h.rows,1,'мс',1,'#5787ef',Math.max(step,h.bucket),'Нет замеров TTFB за выбранный период')
}
function updateWeb(p){
 const stamp=current(p.name)?.last?.ts||0;
 if(p.dirty)drawWeb(p);
 if(p.busy||(p.history&&stamp===p.stamp))return;
 const seq=++p.seq;p.busy=true;
 call('charts',{name:p.name,period:p.period}).then(h=>{
  if(seq!==p.seq||chartRows.get(p.name)!==p)return;
  p.stamp=stamp;p.history=h;p.error='';drawWeb(p)
 }).catch(err=>{
  if(seq===p.seq&&chartRows.get(p.name)===p){p.error=err.message;p.history=null;drawWeb(p)}
 }).finally(()=>{if(seq===p.seq)p.busy=false})
}
function attachWebRows(){
 if(!chartRows.size)return;
 const rows=new Map($$('#rows tr[data-domain]').map(el=>[el.dataset.domain,el]));
 for(const [name,p] of chartRows){
  const parent=rows.get(name);
  if(!parent){removePlots(p);chartRows.delete(name);continue}
  if(!p.element){
   p.element=document.createElement('tr');p.element.className='web-extra';
   p.element.innerHTML='<td colspan="9"></td>'
  }
  if(parent.nextElementSibling!==p.element)parent.after(p.element);
  updateWeb(p)
 }
}
let previousRows='';
function table(){
 $('mailStatus').textContent=data.settings.mail.enabled?'Почта включена · Настроить':'Почта выключена · Настроить';
 const list=data.sites.filter(r=>(!$('status').value||state(r)===$('status').value)&&r.target.name.includes($('search').value.trim().toLowerCase())&&(!$('group').value||'g:'+r.target.group===$('group').value));
 const markup=list.map(r=>{
 const t=r.target,s=r.last,n=t.name,k=state(r),busy=data.running.includes(n)||data.queued.includes(n);
 const proto=t.https?'https':'http';
 const tt=['4','6'].map(ip=>s?.tests[proto+ip]).find(v=>v?.ms>0&&['ok','warn'].includes(v.status));
 return `<tr data-domain="${e(n)}"><td><div class="site-name">
 <button class="name" data-a="details" data-v="${e(n)}" aria-label="${e(n)}" title="${e(s?.cause||n)}"><i class="dot ${k}"></i>${e(n).replace(/\.(?=[^.]+\.)/g,'.<wbr>')}</button>
 <div class="site-meta"><small>${e(t.group||title[k])} · ${duration(t.interval||data.settings.interval)}</small>${mailIcon(r)}</div>
 </div></td>${['dns','tcp','quic'].map(x=>`<td>${signal(s,x)}</td>`).join('')}<td>${chartButton(n,'https',signal(s,'https'))}</td><td>${chartButton(n,'ttfb',val(tt?.ms))}</td><td><b>${rate(r.good,r.n)}</b></td><td title="${dt(s?.ts)}">${busy?'Проверка…':clock(s?.ts)}<small>${t.enabled&&data.due[n]>data.ts?'Далее '+clock(data.due[n]):title[k]}</small></td><td><button title="Проверить" aria-label="Проверить ${n}" data-a="check" data-v="${n}" ${busy?'disabled':''}>↻</button><button title="${t.enabled?'Приостановить':'Возобновить'}" data-a="pause" data-v="${n}">${t.enabled?'Ⅱ':'▶'}</button><button data-a="edit" data-v="${n}" title="Настройки домена">•••</button></td></tr>`
 }).join('')||'<tr><td class="blank" colspan="9">'+($('group').value&&!$('status').value&&!$('search').value?'В этой группе пока нет доменов':data.sites.length?'Нет совпадений':'Добавьте первый домен, чтобы начать наблюдение')+'</td></tr>';
 if(markup!==previousRows){$('rows').innerHTML=markup;previousRows=markup}
 attachWebRows()
}
for(const id of ['search','status'])$(id).oninput=table;
function panel(name,body,compact=false){
 chart?.destroy();chart=null;$('sheet').classList.toggle('compact',compact);
 $('panel').innerHTML=`<div class="spread"><h2>${e(name)}</h2>${btn('close','✕','','')}</div>${body}<div id="error" class="msg" role="alert"></div>`;
 if(!$('sheet').open)$('sheet').showModal()
}
$('sheet').onclose=()=>{active='';chart?.destroy();chart=null};
function add(){
 panel('Добавить домены',`<form id="addForm"><label>Один домен или список<textarea name="names" required rows="5" placeholder="example.org&#10;api.example.org"></textarea></label><p>Разделите имена пробелами, запятыми или переносами строк. Укажите только доменные имена.</p>${groupPicker($('group').value.slice(2))}<div class="buttons"><button class="primary">Добавить</button></div></form>`,true)
}
function edit(n){
 active='';const row=current(n),t=row.target;
 panel(n,`<form id="editForm" data-name="${e(n)}">
 <div class="domain-mail">
 ${toggle('notify_down','Сообщать о недоступности домена',row.notify_down)}
 <small>${data.settings.mail.enabled?'Письма приходят при сбое и восстановлении.':'Отправка писем выключена в разделе «Настройки → Почта».'}</small>
 </div>
 <div class="grid">${groupPicker(t.group)}${number('interval','Интервал, сек. · 0 = общий',t.interval,0,86400)}
 ${field('start','Начало проверок',timefield(t.start),'time','required')}${field('end','Конец проверок',timefield(t.end),'time','required')}</div>
 <small>Часовой пояс UTC${data.settings.utc>=0?'+':''}${data.settings.utc}. Одинаковое время означает круглосуточную проверку. Собственный интервал от 60 секунд.</small>
 <h3 class="detailBlock">Проверки сервисов</h3>
 <small>Укажите порт сервиса. Ноль отключает проверку. UDP проверяется по HTTP/3, DNS отдельно по UDP и TCP.</small>
 <div class="grid">${[['tcp','TCP'],['http','HTTP'],['https','HTTPS и TLS'],['quic','UDP · HTTP/3']].map(([k,l])=>number(k,l,t[k],0,65535)).join('')}<div class="full">${field('path','Путь HTTP(S)',t.path,'text','required maxlength="256"')}</div>
 ${toggle('enabled','Проверять по расписанию',t.enabled)}${toggle('ipv6','Проверять IPv6',t.ipv6)}${toggle('ping','Проверять ICMP',t.ping)}${toggle('require_quic','Учитывать HTTP/3 в статусе',t.require_quic)}</div>
 <div class="buttons">${btn('delete','Удалить',n,'danger')}<button class="primary">Сохранить</button></div></form>`,true);
 $('editForm').querySelector('.buttons').prepend($('error'));
 $('sheet').scrollTop=0
}
let pref='general', mailDirty=false, eventPage=null, eventBack=[];
function selectPref(key){
 pref=key;
 if(view==='options'&&(key==='updates'||location.hash==='#updates'||location.hash==='#metrics'))history.replaceState(null,'',location.pathname+location.search+(key==='updates'?'#updates':''));
 if(key==='updates')showUpdates();
 $$('#preferences button').forEach(b=>{b.classList.toggle('selected',b.dataset.v===key);b.setAttribute('aria-pressed',String(b.dataset.v===key))});
 for(const v of ['general','mail','account','updates'])$('pref-'+v).hidden=v!==key;
}
function updateForm(){
 const p=data.upgrades.policy,utc=data.settings.utc;
 const select=(key,label,choices)=>`<label>${label}<select name="${key}">${choices.map(([k,l])=>`<option value="${k}" ${p[key]===k?'selected':''}>${l}</option>`).join('')}</select></label>`;
 return `<form id="pref-updates" hidden>
 <div id="updateStatus" class="card box" aria-live="polite"></div>
 <div class="card box">
 <h2>Порядок обновления</h2>
 <div class="grid three">
 ${select('mode','Режим',[['confirm','С подтверждением'],['auto','Автоматически'],['off','Отключено']])}
 ${select('hours','Проверять GitHub',[[1,'Каждый час'],[6,'Раз в 6 часов'],[12,'Раз в 12 часов'],[24,'Раз в сутки']])}
 ${select('channel','Канал',[['stable','Stable · стабильные'],['beta','Beta · включая тестовые']])}
 </div>
 <p id="modeHint"></p>
 <div id="updateWindow">
 <div class="grid">
 ${field('start','Устанавливать с',timefield(p.start),'time','required')}
 ${field('end','Устанавливать до',timefield(p.end),'time','required')}
 </div>
 <small>Время расписания UTC${utc>=0?'+':''}${utc}. Можно выбрать период через полночь. Одинаковое время разрешает установку в любой час.</small>
 </div>
 <div class="notice-mail">${toggle('email','Сообщать о новых версиях, установке и ошибках по email',p.email)}</div>
 <small>${data.settings.mail.enabled?'Адрес получателя задан в разделе «Почта».':'Отправка писем выключена. Настройте её в разделе «Почта».'}</small>
 </div>
 <div class="card box"><h2>Защита при установке</h2>
 <p>${data.upgrades.github?"Две независимые проверки SHA-256 по данным GitHub.":"Проверка подписи издателя."} Резервная копия и автоматический откат включены всегда. Монитор ненадолго перезапустится. После установки потребуется повторный вход.</p>
 <div id="updatePrevious"></div></div>
 <div class="card box"><h2>История обновлений</h2><div id="updateHistory"></div></div>
 <div class="buttons"><small id="updateDirty"></small><button class="primary">Сохранить настройки обновлений</button></div>
 </form>`
}
function modeHint(){
 const f=$('pref-updates'),mode=f.elements.mode.value;
 f.elements.hours.disabled=mode==='off';
 $('updateWindow').hidden=mode!=='auto';
 $('modeHint').textContent=({auto:'Новая версия установится без подтверждения в выбранное время.',confirm:'Монитор проверит релизы по расписанию. Для установки нажмите «Обновить сейчас».',off:'Проверять и устанавливать обновления можно вручную.'})[mode]
}
function showUpdates(){
 const f=$('pref-updates');if(!f||!data)return;
 const u=data.upgrades,c=u.latest,can=u.installer&&!data.preview;
 const busy=u.busy||f.dataset.task;
 const signature=JSON.stringify([u,busy,data.preview,!!u.next&&u.next<=data.ts]);
 if(f.dataset.rendered===signature)return;
 f.dataset.rendered=signature;
 const value=(name,val)=>`<div><small>${name}</small><strong>${e(val)}</strong></div>`;
 const status=busy?'Обновление выполняется…':u.error?'Проверка требует внимания':u.available?'Доступна версия '+c.version:!u.checked?'Проверок ещё не было':!c?'Пока нет готовых релизов':'Установлена актуальная версия';
 $('updateStatus').innerHTML=`<div class="spread"><h2>Domain Monitor</h2><span class="tag ${u.error?'partial':u.available?'up':'waiting'}">${e(status)}</span></div>
 <div class="version-grid">${value('Установлено','v'+u.current)}${value('Последний релиз',c?'v'+c.version:'—')}
 ${value('Последняя проверка',dt(u.checked))}${value('Следующая проверка',u.next?(u.next<=data.ts?'В ближайшее время':dt(u.next)):'Вручную')}</div>
 ${u.error?`<p class="warnbox">${e(u.error)}</p>`:''}
 ${c?`<details><summary>Что нового в версии ${e(c.version)} · ${size(c.size)}</summary><p class="releaseNotes">${e(c.notes||'Автор не добавил описание.')}</p></details>`:''}
 ${u.available&&u.blocked===c.version?'<p class="warnbox">После отката эта версия доступна только для ручной установки.</p>':''}
 ${!can?`<small>${data.preview?'Предпросмотр. Доступно сохранение настроек без обращения к GitHub.':'Служба установки недоступна. Можно проверить новые версии.'}</small>`:''}
 <div class="row updaterActions">${btn('upgrade_check','Проверить обновления') }${u.available&&can?btn('upgrade_install','Обновить сейчас',c.version,'primary'):''}</div>`;
 $('updatePrevious').innerHTML=u.previous&&can?btn('upgrade_rollback','Вернуть версию '+e(u.previous),u.previous):'<small>После первой успешной установки здесь появится предыдущая версия.</small>';
 $('updateHistory').innerHTML=u.history.slice(0,40).map(([ts,txt])=>`<div class="updateRecord"><small>${dt(ts)}</small><span>${e(txt)}</span></div>`).join('')||'<small>История пока пуста.</small>';
 f.querySelectorAll('button').forEach(b=>b.disabled=!!busy||(data.preview&&b.type==='button'))
}
function watchUpdates(){
 const f=$('pref-updates');modeHint();showUpdates();
 f.oninput=()=>{modeHint();f.dataset.dirty='1';$('updateDirty').textContent='Есть несохранённые изменения'}
}
async function upgradeTask(action,version){
 const f=$('pref-updates');
 if(f.dataset.dirty)throw Error('Сначала сохраните параметры обновлений');
 if(action!=='upgrade_check'&&!confirm((action==='upgrade_rollback'?'Вернуть версию ':'Установить версию ')+version+'? Монитор перезапустится, потребуется снова войти.'))return;
 f.dataset.task='1';showUpdates();
 try{
  await call(action,{version});
  message(action==='upgrade_check'?'Проверка GitHub завершена':'Задание принято. Дождитесь перезапуска монитора.');
 }finally{delete f.dataset.task;await refresh();showUpdates()}
}
function syncRetention(c){
 const input=$('pref-general').elements.days,box=$('retentionNotice'),grace=c.retention_grace;
 const deadline=grace?.apply_at||0;
 if(input.value===input.defaultValue){
  input.value=input.defaultValue=String(c.days);
  input.dataset.applyAt=deadline;
 }
 const key=c.days+':'+deadline;
 if(box.dataset.key===key)return;
 box.dataset.key=key;box.hidden=!grace;
 if(!grace){box.replaceChildren();return}
 const date=new Date(deadline*1000).toLocaleString('ru-RU',{timeZoneName:'short'});
 box.innerHTML='<div><strong>Сейчас храним историю за '+grace.previous_days+' дн.</strong><br>С '+e(date)+' записи старше '+c.days+' дн. будут удалены.</div>'+
  btn('cancel-retention','Отменить сокращение',deadline);
}
function settings(){
 const c=data.settings,m=c.mail;
 mailDirty=false;
 $('config').innerHTML=`<form id="pref-general">
 <div class="card box"><h2>Расписание</h2><p>Общие параметры для всех доменов. Свой интервал можно задать в меню строки.</p>
 <div class="grid three">${[['interval','Интервал, сек.',60,86400],['timeout','Тайм-аут этапа, сек.',1,15],['parallel','Доменов одновременно',1,8],['retries','Повторных попыток',0,3],['pause','Пауза между ними, сек.',0,30],['failures','Сбоев до уведомления',1,10],['utc','Часовой пояс UTC',-12,14]].map(([k,l,min,max])=>number(k,l,c[k],min,max)).join('')}</div>
 <small>Время событий показано в часовом поясе браузера.</small></div>
 <div class="card box"><h2>Хранение данных</h2>
 <p>Общий срок для проверок доменов, HTTPS и TTFB, доступности интернета, событий и метрик приложения.</p>
 <div class="grid three">${number('days','Срок хранения, дней',c.days,1,365)}</div>
 <small>От 1 до 365 дней. По умолчанию 30 дней. При сокращении срока у вас будет 3 дня (72 часа) на отмену. Домены и настройки сохранятся.</small>
 <div id="retentionNotice" class="warnbox" role="status" hidden></div></div>
 <div class="card box"><h2>DNS и интернет</h2><p>Основной DNS — ${e(c.local_dns)}. Каждую минуту проверяется соединение TCP 443 с 1.1.1.1 и 8.8.8.8.</p><div class="grid">
 ${field('provider','DNS провайдера · IP',c.provider||'')}${toggle('compare','Сравнивать с провайдером, Cloudflare и Google',c.compare)}</div>
 <small>При сравнении внешние DNS получают имена из списка. Ответы разных сетей доставки контента могут различаться.</small></div>
 <div class="buttons"><button class="primary">Сохранить настройки</button></div></form>
 <form id="pref-mail" hidden>
 <div class="card box"><div class="spread"><h2>Отправитель</h2><span class="tag ${m.enabled?'up':'muted'}">${m.enabled?'Отправка включена':'Отправка выключена'}</span></div>
 <p>Укажите почту, от имени которой будут приходить уведомления.</p>
 <div class="grid">
 ${field('from','Email отправителя',m.from,'email','placeholder="monitor@example.org" autocomplete="off" maxlength="254"')}
 ${field('sender_name','Имя отправителя',m.sender_name,'text','placeholder="Domain Monitor" maxlength="80"')}
 ${field('host','Сервер SMTP',m.host,'text','placeholder="smtp.example.org" maxlength="253"')}<label>Соединение<select name="port"><option value="465">465 · TLS</option><option value="587" ${m.port===587?'selected':''}>587 · STARTTLS</option></select></label>
 ${field('login','Логин SMTP',m.login,'text','autocomplete="off" placeholder="По умолчанию email отправителя" maxlength="254"')}
 ${field('password','Пароль приложения почты','','password',`autocomplete="new-password" placeholder="${data.has_password?'Сохранён':'Пароль почтового сервиса'}"`)}
 ${data.has_password?toggle('forget','Удалить сохранённый пароль почты',false):''}</div>
 <small>Пароль приложения хранится в закрытом файле на накопителе Entware. При смене сервера, адреса отправителя или логина SMTP введите пароль заново.</small></div>
 <div class="card box"><h2>Получатель и уведомления</h2><div class="grid">
 ${field('to','Email получателя',m.to,'email','placeholder="you@example.org" maxlength="254"')}
 ${toggle('enabled','Включить уведомления',m.enabled)}</div>
 <p>Чтобы настроить письма о сбое и восстановлении, нажмите конверт под именем домена и сохраните выбор. Эта настройка не влияет на уведомления об интернете, IP, сертификатах и ежедневную сводку.</p>
 ${toggle('daily','Ежедневная сводка в 09:00',m.daily)}${toggle('expiry','До окончания сертификата 14 дней',m.expiry)}${toggle('ip_change','Изменились IP-адреса',m.ip_change)}
 <small class="mailhint">Сохраните настройки и отправьте тестовое письмо. Для проверки можно оставить уведомления выключенными.</small></div>
 <div class="buttons">${btn('mailtest','Тестовое письмо')}<button class="primary">Сохранить почту</button></div></form>
 <form id="pref-account" hidden><div class="card box"><h2>Логин и пароль</h2>
 <p>Можно изменить только логин, только пароль или оба сразу. Изменения действуют для всех способов входа в монитор.</p>
 <div class="grid">
 ${field('username','Логин монитора',data.username,'text','required autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64"')}
 ${field('current_password','Текущий пароль','','password','required autocomplete="current-password"')}
 </div><small>Для логина подходят буквы, цифры и символы . _ @ -</small>
 <div class="grid">
 ${field('new_password','Новый пароль','','password','minlength="16" autocomplete="new-password" placeholder="От 16 символов"')}
 ${field('confirm','Повторите новый пароль','','password','minlength="16" autocomplete="new-password"')}</div>
 <small>Чтобы сохранить прежний пароль, оставьте оба поля нового пароля пустыми.</small>
 <div class="warnbox accountnote">После сохранения все сеансы завершатся. Для повторного входа используйте новые данные.</div>
 <div class="buttons"><button class="primary">Сохранить и выйти</button></div></div></form>${updateForm()}`;
 watchUpdates();
 $('pref-mail').oninput=()=>{mailDirty=true};
 selectPref(pref);
}
function showEvents(){
 const items=eventPage||data.events;
 $('eventList').innerHTML=(items.map(([ts,name,text])=>`<div class="log"><small>${dt(ts)}</small><b>${e(name)}</b><span>${e(text)}</span></div>`).join('')||'<div class="blank">Событий пока нет</div>')+
 `<div class="row pager">${eventBack.length?btn('newer','← Новее'):''}${items.length===80?btn('older','Ранее →',items.at(-1)[3]):''}</div>`
}
function compareDNS(answers){
 const groups=new Map();
 for(const a of answers){
   const key=a.server.split(' · ')[0];
   if(!groups.has(key))groups.set(key,{ips:new Set(),failed:0});
   const x=groups.get(key);
   for(const ip of a.ips)x.ips.add(ip);
   if(['error','truncated'].includes(a.status))x.failed++;
 }
 const local=groups.get('Keenetic');if(!local||groups.size<2)return '';
 const same=[],different=[],empty=[],incomplete=[];
 for(const [name,x] of groups){
   if(x.failed)incomplete.push(name);
   if(name==='Keenetic')continue;
   if(!x.ips.size)empty.push(name);
   else if(x.ips.size===local.ips.size && [...x.ips].every(ip=>local.ips.has(ip)))same.push(name);
   else different.push(name);
 }
 const note=[];
 if(same.length)note.push('С Keenetic совпадают ответы '+same.join(', ')+'.');
 if(different.length)note.push('Другой набор адресов у '+different.join(', ')+'. Для CDN это возможно.');
 if(empty.length)note.push('Без адресов — '+empty.join(', ')+'.');
 if(incomplete.length)note.push('Есть неполные ответы или ошибки — '+incomplete.join(', ')+'.');
 return `<p>${e(note.join(' '))}</p>`;
}
function tests(t){
 const names={dns:'DNS',tcp:'TCP',tls:'TLS',https:'HTTPS',http:'HTTP',quic:'QUIC · HTTP/3',ping:'ICMP',ipv:'IP'};
 return Object.entries(t.tests).map(([k,v])=>`<tr><td>${names[k.slice(0,-1)]||k} · IPv${k.slice(-1)}</td><td>${mark(v.status)} ${title[v.status]}</td><td>${val(v.ms||null)}</td><td class="wraptext">${e(v.detail)}</td></tr>`).join('')
}
function plot(rows){
 if(!rows.length||!$('historyChart'))return;
 const css=getComputedStyle(document.documentElement);const stroke=css.getPropertyValue('--sub').trim();const grid={stroke:css.getPropertyValue('--line').trim()};
 const x=rows.map(r=>r[0]);const vals=[2,3,4,5].map(i=>rows.map(r=>r[i]));
 const host=$('historyChart');const timeline=x.length===1?[x[0]-60,x[0]+60]:[x[0],x.at(-1)];
 chart=new uPlot({width:Math.max(246,host.clientWidth),height:220,scales:{x:{range:timeline},y:{range:(u,min,max)=>[0,Math.max(10,(max||0)*1.15)]}},cursor:{drag:{x:false,y:false}},axes:[{stroke,grid,values:(u,v)=>v.map(t=>new Date(t*1000).toLocaleString('ru-RU',selPeriod>86400?{day:'2-digit',month:'2-digit'}:{hour:'2-digit',minute:'2-digit'}))},{stroke,grid,size:48}],
 series:[{label:'Время',value:(u,v)=>v?(selPeriod>86400?dt(v):clock(v)):'—'},...['DNS','TCP','TLS','TTFB'].map((l,i)=>({label:l,stroke:['#10ad87','#547dec','#ca8730','#c25cbd'][i],width:2,points:{show:rows.length<30},value:(u,v)=>val(v)}))]},[x,...vals],host)
}
const tbl=(titles,body)=>`<div class="scroll"><table><thead><tr>${titles.map(l=>`<th>${l}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
async function showDetails(n){
 const r=current(n);if(!r)return;
 const s=r.last;active=n;const h=await call('history',{name:n,period:selPeriod});if(active!==n)return;
 const oldScroll=$('sheet').open?$('sheet').scrollTop:0;
 panel(n,`<div class="spread"><span class="tag ${state(r)}">${title[state(r)]}</span><div class="row">${btn('edit','Настроить',n)}${btn('check','↻ Проверить',n,'primary')}</div></div>
 <p>${s?dt(s.ts)+' · Попыток '+s.tries+' · '+val(s.elapsed):'Результатов пока нет'}</p>
 <div class="warnbox"><b>Диагностика</b> · ${e(s?.cause||'Ожидается первая проверка')}${r.incident?' · Сбой подтверждён':r.fail?' · Подряд неудач '+r.fail:''}</div>
 <section class="detailBlock"><div class="spread"><h3>Успешно ${rate(h.up,h.total)} · ${h.total} измер.</h3><select id="histPeriod" aria-label="Период истории">${[[3600,'Час'],[86400,'Сутки'],[604800,'Неделя'],[2592000,'Месяц'],[31536000,'Год']].map(([s,l])=>`<option value="${s}" ${s===selPeriod?'selected':''}>${l}</option>`).join('')}</select></div>
 ${bars(h.rows,selPeriod,48)}<div class="range"><span>${dt(data.ts-selPeriod)}</span><span>Сейчас</span></div>
 <div id="historyChart" data-ts="${s?.ts}"></div><small>${h.bucket>1?'График показывает среднее за '+stepLabel(h.bucket)+'. Лента отмечает худшее состояние, процент учитывает все измерения. ':''}Время в мс. TLS включает соединение TCP. TTFB — время до получения заголовков HTTP(S), включая установление соединения.</small></section>
 ${s?`<section class="detailBlock"><h3>Последнее измерение</h3>${tbl(['Этап','Результат','Время','Подробности'],tests(s))}
 <small>Статус ответа HTTP 3xx сохраняется вместе с адресом перенаправления. Переход по нему не выполняется. ICMP и необязательный QUIC не влияют на основной статус.</small></section>
 <section class="detailBlock"><h3>Сравнение DNS</h3>${compareDNS(s.dns)}${tbl(['Сервер','Запрос','Время','TTL','Ответ и CNAME'],s.dns.map(d=>`<tr><td>${e(d.server)}</td><td>${d.transport} · ${d.kind}</td><td>${val(d.ms)}</td><td>${d.ttl??'—'}</td><td class="wraptext">${e(d.ips.join(', ')||d.detail)}<small>${e(d.cname.join(' → '))}</small></td></tr>`).join(''))}</section>`:''}
 <section class="detailBlock"><h3>Интервалы недоступности</h3>${h.outages.length?tbl(['Начало','Окончание','Длительность'],h.outages.map(([a,b])=>`<tr><td>${dt(a)}</td><td>${b?dt(b):'Открыт'}</td><td>${duration((b||data.ts)-a)}</td></tr>`).join('')):'<small>Нет за выбранный период</small>'}</section>
 <section class="detailBlock"><h3>Изменения IP и статуса</h3>${tbl(['Время','IP','Диагностика'],h.changes.map(([a,b,c,d])=>`<tr><td>${dt(a)}</td><td class="wraptext mono">${e(c)}</td><td class="wraptext ${b}">${e(d)}</td></tr>`).join(''))}</section>`);
 $('histPeriod').onchange=ev=>{selPeriod=+ev.target.value;showDetails(n).catch(x=>message(x.message))};plot(h.rows);$('sheet').scrollTop=oldScroll;
}
async function internet(period=86400){
 const rows=await call('line',{period});
 if(!data)return;
 panel('Интернет',`<div class="spread"><h3>Проверка связи</h3><select id="linePeriod" aria-label="Период интернета">${periods.map(([s,l])=>`<option value="${s}" ${period===s?'selected':''}>${l}</option>`).join('')}</select></div><p>Две контрольные точки TCP 443 раз в минуту. ${period>86400?'Показаны средние задержки и худшее состояние каждого интервала.':'Отсутствие ответа от обеих точек указывает на вероятную проблему с подключением.'}</p>${bars(rows,period,48)}<div class="range"><span>${dt(data.ts-period)}</span><span>Сейчас</span></div><section class="detailBlock">${tbl(['Время','Состояние','1.1.1.1','8.8.8.8'],rows.slice().reverse().map(([t,s,a,b])=>`<tr><td>${dt(t)}</td><td class="${s}">${title[s]}</td><td>${val(a)}</td><td>${val(b)}</td></tr>`).join(''))}</section>`);
 $('linePeriod').onchange=ev=>internet(+ev.target.value).catch(err=>message(err.message));
}
document.addEventListener('submit',async ev=>{
 const f=ev.target;if(f.id==='login')return;
 ev.preventDefault();const p=new FormData(f),b=ev.submitter;if(b)b.disabled=true;
 try{
 if(f.id==='pref-updates'){
 const el=f.elements;
 const policy={mode:el.mode.value,channel:el.channel.value,hours:+el.hours.value,start:minutes(el.start.value),end:minutes(el.end.value),email:el.email.checked};
 if(policy.mode==='auto'&&data.upgrades.policy.mode!=='auto'&&!confirm('Разрешить автоматическую установку проверенных версий в выбранное время?'))return;
 await call('upgrade_config',{policy});data.upgrades.policy=policy;
 delete f.dataset.dirty;$('updateDirty').textContent='';
 }else if(f.id==='pref-account'){
 const args=Object.fromEntries(p);
 args.username=args.username.trim();
 if(args.new_password!==args.confirm)throw Error('Новые пароли не совпадают');
 if(args.new_password&&new TextEncoder().encode(args.new_password).length>256)throw Error('Пароль длиннее 256 байт');
 await call('account',args);
 auth(false);$('login').elements.username.value=args.username;$('login').elements.password.focus();
 message('Данные изменены. Войдите с новым логином или паролем.');return
 }else if(f.id==='pref-general'){
 const c=structuredClone(data.settings);
 for(const k of ['interval','timeout','parallel','retries','pause','days','utc','failures'])c[k]=+p.get(k);
 c.compare=p.has('compare');c.provider=p.get('provider').trim()||null;
 const previous_days=Number(f.elements.days.defaultValue);
 const previous_apply_at=Number(f.elements.days.dataset.applyAt);
 const active=activeDays(data.settings);
 if(c.days!==previous_days&&c.days<active&&!confirm('Сократить срок хранения с '+active+' до '+c.days+' дн.? Через 3 дня (72 часа) замеры и события старше '+c.days+' дн. будут удалены без возможности восстановления. До этого можно отменить сокращение.'))return;
 await call('schedule',{settings:c,previous_days,previous_apply_at});editing=false;
 }else if(f.id==='pref-mail'){
 const m={};
 for(const k of ['host','from','to','login','sender_name'])m[k]=p.get(k).trim();
 m.password=p.get('password');m.port=+p.get('port');
 for(const k of ['enabled','expiry','ip_change','daily'])m[k]=p.has(k);
 if(p.has('forget')&&m.password)throw Error('Для замены пароля снимите флажок удаления');
 if((m.enabled||m.password)&&(!m.host||!m.from||!m.to))throw Error('Укажите сервер SMTP и оба адреса почты');
 await call('mail',{mail:m,forget:p.has('forget')});
 f.elements.password.value='';mailDirty=false;editing=false;
 }else if(f.id==='addForm'){await call('add',{text:p.get('names'),group:p.get('group').slice(2)})}
 else if(f.id==='editForm'){
 const t={...current(f.dataset.name).target};
 for(const k of ['tcp','http','https','quic','interval'])t[k]=+p.get(k);
 for(const k of ['ping','ipv6','enabled','require_quic'])t[k]=p.has(k);
 t.group=p.get('group').slice(2);t.path=p.get('path').trim();t.start=minutes(p.get('start'));t.end=minutes(p.get('end'));
 const notify=p.has('notify_down');
 const changed=notify!==f.elements.notify_down.defaultChecked;
 await call('update',{target:t,...(changed?{notify_down:notify}:{})});
 }
 $('sheet').close();message('Сохранено');await refresh()
 }catch(err){message(err.message)}finally{if(b)b.disabled=false}
});
document.addEventListener('click',async ev=>{
 const b=ev.target.closest('button[data-a]');if(!b)return;const {a,v}=b.dataset;
 try{switch(a){
 case 'theme':setTheme(document.documentElement.classList.contains('dark')?'light':'dark');
  if(view==='metrics')drawUsage();chartRows.forEach(drawWeb);break;
 case 'usage-period':if(usage.period!==+v){clearPlots();usage.period=+v;showUsage()}break;
 case 'expand-https':toggleWeb(v,'https');break;
 case 'expand-ttfb':toggleWeb(v,'ttfb');break;
 case 'close-web':{const p=chartRows.get(v);if(p)removePlots(p);chartRows.delete(v);table();break}
 case 'cancel-retention':{
  b.disabled=true;
  try{
   await call('cancel_retention',{previous_days:data.settings.days,previous_apply_at:Number(v)});
   await refresh();message('Сокращение срока отменено');
  }finally{b.disabled=false}
  break;
 }
 case 'exit':await call('logout');auth(false);break;
 case 'view':if(v!==view){
  if(v==='metrics'||location.hash==='#metrics'||location.hash==='#updates')history.replaceState(null,'',location.pathname+location.search+(v==='metrics'?'#metrics':''));
  clearPlots();if(view==='options')$('config').replaceChildren();eventPage=null;eventBack=[];view=v;editing=false;render()}break;
 case 'open-mail':clearPlots();view='options';pref='mail';editing=false;render();window.scrollTo(0,0);break;
 case 'pref':selectPref(v);break;
 case 'upgrade_check':case 'upgrade_install':case 'upgrade_rollback':await upgradeTask(a,v);break;
 case 'older':{const next=await call('events',{before:+v});if(!next.length){message('Это самые ранние события');break}eventBack.push(eventPage);eventPage=next;showEvents();window.scrollTo(0,0);break}
 case 'newer':eventPage=eventBack.pop()||null;showEvents();window.scrollTo(0,0);break;
 case 'all':case 'check':await call('check',{name:v||''});if($('sheet').open)$('error').textContent='Проверка запущена';else message('Проверка запущена');await refresh();break;
 case 'line':await internet();break;
 case 'net-details':await internet(usage.period);break;
 case 'details':await showDetails(v);break;
 case 'add':add();break;
 case 'edit':edit(v);break;
 case 'domain-mail':edit(v);$('editForm').elements.notify_down.focus();break;
 case 'pause':{const t={...current(v).target};t.enabled=!t.enabled;await call('update',{target:t});await refresh();break}
 case 'delete':if(confirm('Удалить '+v+' и историю всех его проверок?')){await call('delete',{name:v});$('sheet').close();await refresh()}break;
 case 'mailtest':if(mailDirty)throw Error('Сначала сохраните изменения в настройках почты');if(!data.has_password||!data.settings.mail.to)throw Error('Сохраните адреса, сервер и пароль почты');if(confirm('Отправить тестовое письмо на сохранённый адрес '+(data.settings.mail.to||'получателя')+'?')){b.disabled=true;await call('mailtest');message('SMTP-сервер принял тестовое письмо')}break;
 case 'close':$('sheet').close();break;
 case 'cancel-group':$('groupDialog').close();break;
 }}catch(err){message(err.message)}finally{b.disabled=false}
});
window.addEventListener('hashchange',()=>{
 if(data&&location.hash==='#updates'&&!$('sheet').open&&!$('groupDialog').open){if(view!=='options'){clearPlots();view='options';editing=false;pref='updates';render()}else selectPref('updates')}
 if(data&&view==='sites'&&location.hash==='#metrics'&&!$('sheet').open&&!$('groupDialog').open)document.querySelector('#tabs [data-v="metrics"]').click()
});
window.onresize=()=>{if(chart&&$('historyChart'))chart.setSize({width:$('historyChart').clientWidth,height:220})};
refresh();
