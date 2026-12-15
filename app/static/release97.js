'use strict';
// A logical rule is (type, normalized domain); storage remains scope-compatible.
subtitles.rules='Один домен — несколько назначений политик';
subtitles.matrix='Назначения FQDN и GeoSite / GeoIP для каждого устройства';
function fqdnGroups97(){
  const map=new Map();
  for(const r of S.rules||[]){const k=JSON.stringify([r.kind,r.domain]);if(!map.has(k))map.set(k,{key:k,kind:r.kind,domain:r.domain,rows:[]});map.get(k).rows.push(r);}
  return [...map.values()].sort((a,b)=>a.domain.localeCompare(b.domain)||a.kind.localeCompare(b.kind));
}
function fqdnEffective97(x,d){const rank={global:0,group:1,device:2};return x.rows.filter(r=>r.scope==='global'||r.scope==='group'&&r.scope_id===d.group_id||r.scope==='device'&&r.scope_id===d.id).sort((a,b)=>rank[b.scope]-rank[a.scope])[0];}
function policy97(p){return p&&p!=='NONE'?pill(policyOptions().find(([id])=>id===p)?.[1]||p,p):pill(p==='NONE'?'Не применять':'Нет назначения','status-pending');}
let fqdnOffset97=0;
rulesTable=function(){const q=filter.trim().toLocaleLowerCase();const rows=fqdnGroups97().filter(x=>[x.domain,x.kind,...x.rows.flatMap(r=>[r.note,r.policy,scopeName(r)])].join(' ').toLocaleLowerCase().includes(q));fqdnOffset97=Math.max(0,Math.min(fqdnOffset97,Math.floor(Math.max(0,rows.length-1)/100)*100));return '<div class="toolbar"><span class="muted">'+(rows.length?fqdnOffset97+1:0)+'–'+Math.min(rows.length,fqdnOffset97+100)+' из '+rows.length+'</span>'+btn('←','fqdn97prev')+btn('→','fqdn97next')+'</div>'+table(['Домен','Тип','Глобальная политика','Назначения','Комментарии','Действия'],rows.slice(fqdnOffset97,fqdnOffset97+100).map(x=>[
  '<strong>'+esc(x.domain)+'</strong>',esc(x.kind),policy97(x.rows.find(r=>r.scope==='global')?.policy),
  '<span title="'+esc(x.rows.map(r=>scopeName(r)+': '+r.policy).join('\n'))+'">'+x.rows.filter(r=>r.scope==='group').length+' групп · '+x.rows.filter(r=>r.scope==='device').length+' устройств</span>',
  esc([...new Set(x.rows.map(r=>r.note).filter(Boolean))].join(' · ')),
  '<div class="actions">'+btn('Назначения','fqdn97edit',x.key)+btn('Удалить','fqdn97delete',x.key,'danger')+'</div>'
]),'rules-table');};
function fqdnModal97(x){
  const scopes=[{scope:'global',scope_id:'',label:'Все устройства'},...S.groups.map(g=>({scope:'group',scope_id:g.id,label:'Группа: '+g.name})),...S.devices.map(d=>({scope:'device',scope_id:d.id,label:d.name}))];
  const opts=[['','Наследовать / нет назначения'],['NONE','Не применять'],...policyOptions()];
  const fingerprint=S.fingerprint;
  const body='<div class="assignment-grid fqdn97-top">'+inp('domain','Домен',x?.domain||'','text',true)+sel('kind','Тип',[['DOMAIN-SUFFIX','DOMAIN-SUFFIX'],['DOMAIN','DOMAIN'],['DOMAIN-KEYWORD','DOMAIN-KEYWORD']],x?.kind||'DOMAIN-SUFFIX')+'</div><p class="muted">Устройство → группа → глобальная политика. «Не применять» отменяет только данное FQDN-правило; другие правила и источники могут совпасть.</p><div class="fqdn97-scopes">'+scopes.map((s,i)=>{const r=x?.rows.find(v=>v.scope===s.scope&&v.scope_id===s.scope_id);return '<div class="fqdn97-row"><strong>'+esc(s.label)+'</strong><select name="p'+i+'" aria-label="'+esc(s.label)+'">'+options(opts,r?.policy||(!x&&i===0?'PROXY':''))+'</select><input name="n'+i+'" maxlength="500" placeholder="Комментарий" aria-label="Комментарий · '+esc(s.label)+'" value="'+esc(r?.note||'')+'"></div>';}).join('')+'</div>';
  modal(x?'Назначения — '+x.domain:'Добавить FQDN',body,async f=>{
    const assignments=scopes.flatMap((s,i)=>f['p'+i]?[{scope:s.scope,scope_id:s.scope_id,policy:f['p'+i],note:f['n'+i]}]:[]);
    if(!assignments.length){if(!x)throw Error('Выберите хотя бы одно назначение');if(!confirm('Все назначения будут удалены, включая само FQDN-правило. Продолжить?'))throw Error('Удаление отменено');}
    return api('fqdn/assignments','PUT',{kind:f.kind,domain:f.domain,old_kind:x?.kind,old_domain:x?.domain,assignments,fingerprint});
  });
}
let matrixTab97=readPref('matrixTab97','all'),matrixQuery97=readPref('matrixQuery97'),matrixOffset97=0;
const matrixPageSize97=50;
function matrixItems97(){const list=[];if(matrixTab97!=='fqdn')for(const x of S.sources||[])list.push({label:x.name,kind:x.behavior==='ipcidr'?'GeoIP':'GeoSite',src:x});if(matrixTab97!=='sources')for(const x of fqdnGroups97())list.push({label:x.domain,kind:x.kind,fqdn:x});const q=matrixQuery97.trim().toLocaleLowerCase();return list.filter(x=>(x.label+' '+x.kind).toLocaleLowerCase().includes(q));}
function matrixRows97(){const items=matrixItems97();matrixOffset97=Math.max(0,Math.min(matrixOffset97,Math.floor(Math.max(0,items.length-1)/matrixPageSize97)*matrixPageSize97));const visible=items.slice(matrixOffset97,matrixOffset97+matrixPageSize97);
  return '<div class="toolbar matrix97-pager"><span class="muted">'+(items.length?matrixOffset97+1:0)+'–'+Math.min(items.length,matrixOffset97+matrixPageSize97)+' из '+items.length+'</span>'+btn('←','matrix97prev')+btn('→','matrix97next')+'<label class="matrix97-select"><input type="checkbox" id="matrix97select"> Выбрать видимые ячейки</label></div>'+table(['Правило / источник',...S.devices.map(d=>d.name)],visible.map(x=>[
    '<strong>'+esc(x.label)+'</strong><br><small class="muted">'+esc(x.kind)+'</small>'+(x.src?'<br>'+sourceStatus(x.src):''),
    ...S.devices.map(d=>{const a=x.src?assigned(x.src,d):fqdnEffective97(x.fqdn,d),cell=x.src?{source:x.src.id,device:d.id}:{rule_kind:x.fqdn.kind,domain:x.fqdn.domain,device:d.id},key=JSON.stringify(cell);return '<div class="matrix8cell"><input type="checkbox" data-cell="'+esc(key)+'" aria-label="'+esc(x.label+' / '+d.name)+'"><button type="button" class="matrix-cell" data-cmd="matrix97one" data-id="'+esc(key)+'">'+policy97(a?.policy)+'<small>'+esc(a?({global:'Глобальное',group:'Группа',device:'Устройство'})[a.scope]:'Нет назначения')+'</small></button></div>';})
  ]),'matrix8wrap');
}
function setupMatrix97(){const list=$('#matrix97list');if(!list)return;const redraw=()=>{list.innerHTML=matrixRows97();const all=$('#matrix97select');all.onchange=()=>list.querySelectorAll('[data-cell]').forEach(e=>e.checked=all.checked);};redraw();$('#matrix97filter').oninput=e=>{matrixQuery97=e.target.value;writePref('matrixQuery97',matrixQuery97);matrixOffset97=0;redraw();};}
matrixView=function(){return '<div class="panel"><div class="toolbar">'+btn('Массовое назначение','matrix97bulk','','primary')+btn('Копировать назначения','matrix83copy')+btn('Опубликовать','publish')+btn('Обновить','reload')+'</div><div class="toolbar"><div class="matrix97-tabs" role="group" aria-label="Тип правил">'+[['all','Все правила'],['sources','Источники GeoSite / GeoIP'],['fqdn','Правила FQDN']].map(([v,l])=>'<button type="button" data-cmd="matrix97tab" data-id="'+v+'" aria-pressed="'+(matrixTab97===v)+'" class="'+(matrixTab97===v?'primary':'ghost')+'">'+esc(l)+'</button>').join('')+'</div><input id="matrix97filter" type="search" placeholder="Поиск правила или источника" value="'+esc(matrixQuery97)+'"></div><p class="muted">Устройство → группа → глобальная политика. Выбор ячеек действует на текущей странице; фильтрация или переход на другую страницу сбрасывает выбор.</p><div id="matrix97list"></div></div>';};
function matrixEdit97(cells){if(!cells.length){notice('Выберите ячейки',true);return;}const fingerprint=S.fingerprint;modal('Назначение · '+cells.length+' ячеек',sel('policy','Политика',[['','Наследовать'],['NONE','Не применять'],...policyOptions()],'PROXY')+'<p class="muted">Сброс последнего назначения FQDN удаляет запись из черновика. Изменения применяются после публикации.</p>',f=>api('matrix','POST',{fingerprint,cells:cells.map(c=>({...c,policy:f.policy}))}));}
const render97=render;render=function(){render97();if(page==='matrix')setupMatrix97();};
const command97=command;command=async function(cmd,id){
  if(cmd==='fqdn97prev'||cmd==='fqdn97next'){fqdnOffset97+=cmd==='fqdn97prev'?-100:100;$('#rulelist').innerHTML=rulesTable();return;}
  if(cmd==='matrix97tab'){matrixTab97=id;writePref('matrixTab97',id);matrixOffset97=0;render();return;}
  if(cmd==='addrule')return fqdnModal97();
  if(cmd==='fqdn97edit'||cmd==='fqdn97delete'){const x=fqdnGroups97().find(r=>r.key===id);if(!x)return;if(cmd==='fqdn97edit')return fqdnModal97(x);if(confirm('Удалить FQDN '+x.domain+' со всеми назначениями?')){await api('fqdn/assignments','PUT',{kind:x.kind,domain:x.domain,old_kind:x.kind,old_domain:x.domain,assignments:[],fingerprint:S.fingerprint});await reload();}return;}
  if(cmd==='matrix97one')return matrixEdit97([JSON.parse(id)]);
  if(cmd==='matrix97bulk')return matrixEdit97([...document.querySelectorAll('#matrix97list [data-cell]:checked')].map(e=>JSON.parse(e.dataset.cell)));
  if(cmd==='matrix97prev'||cmd==='matrix97next'){matrixOffset97+=cmd==='matrix97prev'?-matrixPageSize97:matrixPageSize97;setupMatrix97();return;}
  if(cmd==='matrix83copy'){const opts=S.devices.map(d=>[d.id,d.name]),fingerprint=S.fingerprint;return modal('Копирование назначений','<p class="muted">Копируются итоговые политики выбранного типа как индивидуальные назначения целевого устройства.</p>'+sel('source','Откуда',opts)+sel('target','Куда',opts)+sel('type','Что копировать',[['all','Все правила'],['fqdn','Только FQDN'],['sources','Только источники']],'all'),f=>api('matrix/copy','POST',{source:f.source,target:f.target,include_fqdn:f.type!=='sources',include_sources:f.type!=='fqdn',fingerprint}));}
  return command97(cmd,id);
};

const ruleFilter97=$('#content').oninput;$('#content').oninput=function(e){if(e.target.id==='filter')fqdnOffset97=0;return ruleFilter97?.call(this,e);};
