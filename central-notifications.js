(() => {
  'use strict';
  if (window.__MNFG_CENTRAL_NOTIFICATIONS__) return;
  window.__MNFG_CENTRAL_NOTIFICATIONS__ = true;
  const API = 'https://mnfg-app.onrender.com';
  const ICONS = { like:'👍', heart:'❤️', comment:'💬', audio_message:'✉️', audio_voice:'🎙️', audio_call:'📞', friend_request:'👤', home_friend_request:'👥' };
  const LABELS = { like:'Like', heart:'Heart', comment:'Comment', audio_message:'Audio Message', audio_voice:'Voice Message', audio_call:'Audio Call', friend_request:'Friend Request', home_friend_request:'Home Friend Request' };
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  const relative = value => {
    const ms = Date.now() - new Date(value).getTime();
    if (!Number.isFinite(ms) || ms < 0) return 'এখন';
    const mins = Math.floor(ms/60000);
    if (mins < 1) return 'এখন';
    if (mins < 60) return mins+' মিনিট আগে';
    const hours=Math.floor(mins/60);
    if(hours<24)return hours+' ঘণ্টা আগে';
    const days=Math.floor(hours/24);
    if(days<30)return days+' দিন আগে';
    return new Date(value).toLocaleDateString();
  };
  const header = document.querySelector('header.topbar, header.top, header.topbar, header');
  if (!header) return;
  const bell = document.createElement('button');
  bell.type='button'; bell.className='mnfg-central-bell'; bell.setAttribute('aria-label','Notifications'); bell.setAttribute('aria-expanded','false');
  bell.innerHTML='<span aria-hidden="true">🔔</span><span class="mnfg-central-badge" hidden>0</span>';
  const style=document.createElement('style');
  style.textContent=`
    .mnfg-central-request-status{display:block;margin:7px 0 0 49px;color:#587363;font-size:12px;font-weight:700}
    .mnfg-central-header-layout{display:grid!important;grid-template-columns:42px minmax(0,1fr) 42px!important;align-items:center!important;gap:10px!important;justify-content:initial!important}.mnfg-central-header-layout>.back,.mnfg-central-header-layout>.nav-square{grid-column:1;grid-row:1;justify-self:start}.mnfg-central-header-layout>.brand,.mnfg-central-header-layout>div:not(.mnfg-central-bell){grid-column:2;grid-row:1;justify-self:center;min-width:0;text-align:center}.mnfg-central-header-layout>.mnfg-central-bell{grid-column:3;grid-row:1;justify-self:end}
    .mnfg-central-bell{position:relative;flex:none;width:42px;height:42px;margin-left:auto;border:1px solid #dce9df;border-radius:13px;background:#eff8f1;color:#08783d;font-size:21px;display:grid;place-items:center;cursor:pointer;z-index:60}
    .mnfg-central-badge{position:absolute;top:-5px;right:-5px;min-width:18px;height:18px;padding:0 4px;border-radius:99px;background:#dc2626;color:#fff;font:800 10px/18px Inter,Arial,sans-serif;text-align:center;border:1px solid #fff}
    .mnfg-central-panel{position:fixed;z-index:9999;top:72px;right:10px;width:min(390px,calc(100vw - 20px));max-height:min(72vh,620px);overflow:auto;background:#fff;border:1px solid #dce9df;border-radius:16px;box-shadow:0 14px 42px #063c1d35;padding:10px;color:#173c27}
    .mnfg-central-panel[hidden]{display:none}
    .mnfg-central-panel-head{display:flex;align-items:center;justify-content:space-between;padding:6px 5px 10px;font-weight:850}
    .mnfg-central-entry{padding:2px 0;border-radius:11px}.mnfg-central-actions{display:flex;gap:7px;padding:0 8px 8px 56px}.mnfg-central-actions button{border:0;border-radius:8px;padding:7px 11px;background:#eaf6ec;color:#08783d;font-size:11px;font-weight:800;cursor:pointer}.mnfg-central-actions button:last-child{background:#f3f4f6;color:#56635a}.mnfg-central-row{width:100%;display:flex;align-items:center;gap:10px;padding:11px 8px;border:0;border-radius:11px;background:#fff;text-align:left;color:#173c27;cursor:pointer}
    .mnfg-central-row.unread{background:#e9f7ed}
    .mnfg-central-row:hover{background:#f1f8f3}
    .mnfg-central-icon{width:38px;height:38px;display:grid;place-items:center;flex:none;border-radius:50%;background:#eff6f0;font-size:18px}
    .mnfg-central-copy{min-width:0;flex:1}
    .mnfg-central-title{display:block;font-size:13px;line-height:1.35;font-weight:800;overflow-wrap:anywhere}
    .mnfg-central-body{display:block;margin-top:3px;color:#66786d;font-size:12px;line-height:1.35;overflow-wrap:anywhere}
    .mnfg-central-time{display:block;margin-top:5px;color:#829187;font-size:10px}
    .mnfg-central-dot{width:8px;height:8px;flex:none;border-radius:50%;background:#159447}
    .mnfg-central-empty{padding:24px 8px;text-align:center;color:#718477;font-size:13px}
    .mnfg-central-more{display:block;margin:8px auto 3px;padding:9px 15px;border:0;border-radius:10px;background:#eaf6ec;color:#08783d;font-weight:800;cursor:pointer}
    #centralNotificationPageList{display:grid;gap:6px}
    @media(max-width:480px){.mnfg-central-panel{top:66px;right:8px;width:calc(100vw - 16px)}}
  `;
  document.head.append(style);
  const backControl=header.querySelector(':scope > .back, :scope > .nav-square');
  const brandOrTitle=Array.from(header.children).find(node=>node!==backControl && !node.classList.contains('mnfg-central-bell'))||null;
  if(backControl){
    header.classList.add('mnfg-central-header-layout');
    header.insertBefore(backControl,header.firstChild);
    if(brandOrTitle) header.insertBefore(brandOrTitle,backControl.nextSibling);
  }
  header.append(bell);
  const panel=document.createElement('section');panel.className='mnfg-central-panel';panel.hidden=true;panel.setAttribute('aria-label','Notifications');
  panel.innerHTML='<div class="mnfg-central-panel-head"><span>Notifications</span><span class="mnfg-central-panel-count"></span></div><div class="mnfg-central-panel-list"></div><button class="mnfg-central-more" type="button">সব নোটিফিকেশন দেখুন</button>';
  document.body.append(panel);
  const badge=bell.querySelector('.mnfg-central-badge'),panelList=panel.querySelector('.mnfg-central-panel-list'),countLabel=panel.querySelector('.mnfg-central-panel-count');
  const pageList=document.getElementById('centralNotificationPageList');
  let current=[],busy=false,serverUnreadCount=0;
  const safeTarget=value=>{try{const u=new URL(value,location.href);return u.origin===location.origin?u.href:'notifications.html'}catch{return 'notifications.html'}};
  const makeRow=(item)=>{
    const entry=document.createElement('div');entry.className='mnfg-central-entry';entry.dataset.notificationId=item.id;
    const row=document.createElement('button');row.type='button';row.className='mnfg-central-row'+(!item.read_at?' unread':'');
    const icon=document.createElement('span');icon.className='mnfg-central-icon';icon.textContent=ICONS[item.type]||'🔔';
    const copy=document.createElement('span');copy.className='mnfg-central-copy';
    const title=document.createElement('span');title.className='mnfg-central-title';title.textContent=item.actor_name||'MNFG User';
    const body=document.createElement('span');body.className='mnfg-central-body';body.textContent=item.body||LABELS[item.type]||'নতুন নোটিফিকেশন';
    const time=document.createElement('span');time.className='mnfg-central-time';time.textContent=(LABELS[item.type]||'Notification')+' · '+relative(item.created_at);
    copy.append(title,body,time);row.append(icon,copy);
    if(!item.read_at){const dot=document.createElement('span');dot.className='mnfg-central-dot';dot.setAttribute('aria-label','Unread');row.append(dot);}
    row.addEventListener('click',()=>openItem(item));entry.append(row);
    const requestId=item.type==='home_friend_request'?(item.target_id||item.metadata?.request_id):item.metadata?.request_id;
    if(['friend_request','home_friend_request'].includes(item.type)&&requestId){
      if(item.type==='home_friend_request'&&item.action_status&&item.action_status!=='pending'){
        const status=document.createElement('span');status.className='mnfg-central-request-status';
        status.textContent=item.action_status==='accepted'?'ইতিমধ্যে Home Friend হয়েছেন':item.action_status==='rejected'?'Friend Request Reject করা হয়েছে':'এই কাজটি হয়ে গেছে';
        entry.append(status);
      }else{
        const actions=document.createElement('div');actions.className='mnfg-central-actions';
        const accept=document.createElement('button');accept.type='button';accept.textContent='Accept';
        const reject=document.createElement('button');reject.type='button';reject.textContent='Reject';
        const act=async(action,button)=>{
          button.disabled=true;
          try{
            const requestPath=item.type==='home_friend_request'?'/home-friends/requests/':'/friends/requests/';
            const response=await fetch(API+requestPath+encodeURIComponent(requestId)+(action==='accept'?'/accept':''),{method:action==='accept'?'POST':'DELETE',credentials:'include',headers:{Accept:'application/json'}});
            const data=await response.json().catch(()=>({}));
            if(!response.ok)throw Error(data.detail||'Friend Request update failed');
            try{await fetch(API+'/notifications/'+encodeURIComponent(item.id)+'/read',{method:'POST',credentials:'include',headers:{Accept:'application/json'}});}catch(_){}
            await refresh();
          }catch(error){button.disabled=false;alert(error.message||'Friend Request update failed');}
        };
        accept.addEventListener('click',event=>{event.stopPropagation();act('accept',accept);});
        reject.addEventListener('click',event=>{event.stopPropagation();act('reject',reject);});
        actions.append(accept,reject);entry.append(actions);
      }
    }
    return entry;
  };
  const render=()=>{
    const unread=serverUnreadCount;
    badge.hidden=unread===0;badge.textContent=unread>99?'99+':String(unread);
    countLabel.textContent=unread+' unread';
    panelList.replaceChildren();
    if(!current.length){const e=document.createElement('div');e.className='mnfg-central-empty';e.textContent='এখনো কোনো নোটিফিকেশন নেই।';panelList.append(e);}
    else current.slice(0,8).forEach(x=>panelList.append(makeRow(x)));
    if(pageList){
      pageList.replaceChildren();
      if(!current.length){const e=document.createElement('div');e.className='mnfg-central-empty';e.textContent='এখনো কোনো নোটিফিকেশন নেই।';pageList.append(e);}
      else current.forEach(x=>pageList.append(makeRow(x)));
    }
  };
  async function refresh(){
    if(busy||document.visibilityState==='hidden')return;
    busy=true;
    try{
      const r=await fetch(API+'/notifications?limit=200',{credentials:'include',headers:{Accept:'application/json'},cache:'no-store'});
      if(r.status===401){busy=false;return;}
      if(!r.ok)throw Error('Notification load failed');
      const data=await r.json();current=Array.isArray(data.notifications)?data.notifications:[];serverUnreadCount=Number(data.unread_count)||0;
      try{await window.MNFGCache?.set?.('central:notifications',data)}catch(_){}
      render();
    }catch(_){}finally{busy=false;}
  }
  async function openItem(item){
    const target=safeTarget(item.target_url);
    panel.hidden=true;bell.setAttribute('aria-expanded','false');
    if(!item.read_at){
      try{await fetch(API+'/notifications/'+encodeURIComponent(item.id)+'/read',{method:'POST',credentials:'include',headers:{Accept:'application/json'}});}catch(_){}
      item.read_at=new Date().toISOString();serverUnreadCount=Math.max(0,serverUnreadCount-1);render();
    }
    location.href=target;
  }
  bell.addEventListener('click',()=>{panel.hidden=!panel.hidden;bell.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)refresh();});
  panel.querySelector('.mnfg-central-more').addEventListener('click',()=>{location.href='notifications.html';});
  document.addEventListener('click',event=>{if(!panel.contains(event.target)&&!bell.contains(event.target)){panel.hidden=true;bell.setAttribute('aria-expanded','false');}});
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')refresh();});
  const params=new URLSearchParams(location.search),focusId=params.get('friend_request_id')||params.get('home_friend_request_id');
  if(focusId)setTimeout(()=>{const entry=document.querySelector('#centralNotificationPageList [data-notification-id]');const target=current.find(x=>x.metadata?.request_id===focusId);if(target){const node=document.querySelector('#centralNotificationPageList [data-notification-id="'+CSS.escape(target.id)+'"]');node?.scrollIntoView({behavior:'smooth',block:'center'});}},1200);
  async function hydrateNotifications(){
    try{
      const cached=await window.MNFGCache?.get?.('central:notifications');
      if(cached){current=Array.isArray(cached.notifications)?cached.notifications:[];serverUnreadCount=Number(cached.unread_count)||0;render();}
    }catch(_){}
    refresh();
  }
  hydrateNotifications();setInterval(refresh,8000);
})();