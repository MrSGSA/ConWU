'use strict';

 // Encoded as virtual key | Ctrl 0x100 | Alt 0x200 | Shift 0x400. The
 // embedded player's SDL event loop reads the same five bindings.
 const projectionKeys=(()=>{
  const definitions=['释放或捕捉键鼠','展开或收起控制栏','切换全屏','停止串流','性能统计'];
  const defaults=[0x75a,0x744,0x758,0x751,0x553];
  const list=$('projection-key-list'),message=$('projection-key-message');
  let saved=defaults.slice(),pending=defaults.slice(),recording=-1;
  function valid(n){
   if(!Number.isInteger(n)||n<0||n>0x7ff)return false;
   const key=n&255;
   if([0x143,0x156,0x158,0x141,0x15a,0x273,0x157,0x557,0x354,0x152].includes(n))return false;
   return key>=112&&key<=123||key>=65&&key<=90||key>=48&&key<=57;
  }
  function chord(e){
   const code=e.code;
   const k=/^Key[A-Z]$|^Digit[0-9]$/.test(code)?code.charCodeAt(code.length-1):
     /^F(?:[1-9]|1[0-2])$/.test(code)?111+Number(code.slice(1)):0;
   return k&&!e.metaKey?k|(e.ctrlKey?256:0)|(e.altKey?512:0)|(e.shiftKey?1024:0):0;
  }
  function label(n){
   const k=n&255;
   return [n&256?'Ctrl':'',n&512?'Alt':'',n&1024?'Shift':'',k>=112?'F'+(k-111):String.fromCharCode(k)].filter(Boolean).join(' + ');
  }
  function hydrate(value){
   if(Array.isArray(value)&&value.length===defaults.length&&value.every(valid)&&new Set(value).size===value.length)saved=value.slice();
  }
  function show(index=-1,warning=''){
   recording=index;
   message.textContent=warning;
   for(const [i,button] of [...list.querySelectorAll('button')].entries()){
    button.setAttribute('aria-pressed',String(i===recording));
    button.textContent=i===recording?'请按快捷键…':label(pending[i]);
   }
  }
  for(const [i,name] of definitions.entries()){
   const row=document.createElement('div'),button=document.createElement('button');
   row.textContent=name;
   button.className='btn compact';
   button.type='button';
   button.setAttribute('aria-label','修改'+name+'快捷键');
   button.onclick=()=>show(recording===i?-1:i);
   button.onblur=()=>{if(i===recording)show();};
   row.append(button);list.append(row);
  }
  $('projection-keys-reset').onclick=()=>{pending=defaults.slice();show();};
  const dialog=$('projection-keys-dialog');
  let previous;
  $('projection-keys-open').onclick=()=>{
   hydrate(workspaceState?.deviceSettings?.projectionShortcuts);
   previous=saved.slice();
   pending=saved.slice();
   show();
   dialog.showModal();
  };
  $('projection-keys-close').onclick=()=>dismissDialog(dialog);
  $('projection-keys-save').onclick=async()=>{
   const before=previous,hotkeys=pending.slice();
   try{
    await command('projection-shortcuts',{networkId:'',previousHotkeys:before,hotkeys},true);
    if(previous===before&&dialog.open){
     hydrate(hotkeys);
     await dismissDialog(dialog);
     notify('快捷键已保存');
    }
   }catch(error){if(previous===before&&dialog.open)show(-1,error.message);}
  };
  dialog.addEventListener('close',()=>show());
  window.addEventListener('keydown',e=>{
   if(recording<0||!dialog.open)return;
   if(e.key==='Tab'){show();return;}
   e.stopImmediatePropagation();
   e.preventDefault();
   if(e.key==='Escape'){show();return;}
   if(e.repeat||['Shift','Alt','Control','Meta'].includes(e.key))return;
   const n=chord(e),other=pending.indexOf(n);
   if(!valid(n))return show(recording,'支持单个字母、数字、F1–F12 或组合键。请避开系统和复制粘贴快捷键。');
   if(other!==-1&&other!==recording)return show(recording,'已用于“'+definitions[other]+'”');
   pending[recording]=n;
   show();
  },true);
  return {
   hydrate,
   match:e=>saved.indexOf(chord(e)),get values(){return saved;},hint:i=>label(saved[i])
  };
 })();

const projectionMode = (() => {
 const switcher = $('mode-switch');
 const deviceList = $('projection-device-list');
 const desktop = typeof window.conwuProjectionSurface === 'function';
 let lastNetworkPage = 'overview';
 let selected = '';
 let stage = null, frame = 0, poll = 0, fullscreen = false, transition = null, requests = Promise.resolve();
 let endingSession = '', endedSession = '', presentedSession='';
 // Poll only across a first/last-frame notification. The native player can
 // finish between two ordinary (2 s) service snapshots.
 function catchUp(id,ended){
  for(const delay of [45,210,640]){
   setTimeout(()=>{
    if(page!=='projection'||busy||document.hidden||sessionId()!==id)return;
    if(ended?endedSession===id:presentedSession===id&&phase()==='starting')void refresh();
   },delay);
  }
 }
 // The native host starts hidden. Retire its last placement once when leaving playback.
 let surfacePlaced = true;
 const completedJobs = new Set();
 let observedJobs = false;
 const sidebar = switcher.closest('.sidebar'), handle=$('projection-handle');
 let expanded=true,captured=false,playingId='',moving=0;
 const stats = new Map();
 function statsEnabled(id){
  const n=device(id);
  if(!n?.status.peers[0]?.deviceId)return false;
  const key=keyFor(n);
  return stats.get(key)??!!n.status.projection?.showStats;
 }
 function setStats(id,enabled){
  const n=device(id);
  if(!n?.status.peers[0]?.deviceId)return;
  const key=keyFor(n);
  stats.set(key,enabled);
  schedule();
 }
 function paintDock(){
  const projection=page==='projection',playing=projection&&phase()==='playing';
  const visible=!playing||expanded;
  $('projection-rail-title').hidden=!projection;
  $('projection-keys-open').hidden=!projection;
  sidebar.dataset.dock=visible?'open':'closed';
  for(const child of sidebar.children)if(child!==handle)child.inert=projection&&!visible;
  handle.hidden=!playing;
  handle.disabled=captured||!playing;
  handle.setAttribute('aria-expanded',String(visible));
  const title=(visible?'收起':'展开')+'控制栏';
  handle.setAttribute('aria-label',title);
  handle.title=title+' · '+projectionKeys.hint(1);
  document.body.classList.toggle('projection-captured',playing&&captured);
 }
 function setDock(open){
  if(captured||phase()!=='playing'||page!=='projection')return;
  expanded=open;
  paintDock();
  schedule();
 }
 function followMotion(e){
  if(page!=='projection'||!sessionId()||e.propertyName!=='transform'||(e.target!==sidebar&&e.target.tagName!=='DIALOG'))return;
  const until=performance.now()+390;
  cancelAnimationFrame(moving);
  const tick=()=>{
   schedule();
   if(performance.now()<until&&page==='projection'&&sessionId()&&
      [sidebar,...document.querySelectorAll('dialog[open]')].some(el=>el.getAnimations().some(a=>a.transitionProperty==='transform'&&a.playState==='running'))){
    moving=requestAnimationFrame(tick);
   }
  };
  tick();
 }
 function dockState(){
  const id=page==='projection'&&phase()==='playing'?sessionId():'';
  if(id!==playingId){
   playingId=id;
   expanded=!id;
   captured=false;
  }
  paintDock();
 }

 const covers = new Map();
 const playbackSizes = new Map();
 const device = id => workspaceState?.networks?.find(n => n.id === id);
 const identity = n => ({networkId:n.id,deviceId:n.status.peers[0].deviceId});
 const keyFor = n => JSON.stringify([n.id,n.status.peers[0].deviceId]);
 const usable = n => !!(n?.status.projection?.authorized && !n.status.networkRevoked && n.status.peers[0]?.deviceId);
 const connected = n => usable(n) && online && n.status.peers[0].connected;
 const liveTools = n => usable(n) && online && n.status.peers[0].connected && n.status.projection.companionReady;
 const sessionId = () => transition?.id || endingSession || workspaceState?.projectionMoonlight?.networkId;
 const validSize = value => Array.isArray(value) && value.length===2 &&
   value.every(n=>Number.isInteger(n)&&n>0&&n<=16384);
 const sizeSetting = key => 'conwu-projection-size-'+key;

 function lastSize(n) {
  if(!n?.status.peers[0]?.deviceId)return null;
  const key=keyFor(n);
  if(!playbackSizes.has(key)){
   let record=null;
   try{
    const saved=JSON.parse(localStorage.getItem(sizeSetting(key)));
    if(validSize(saved?.video))record=saved;
   }catch{}
   playbackSizes.set(key,record);
  }
  return playbackSizes.get(key);
 }

 function sizeStage() {
  if(!stage?.isConnected)return;
  const n=device(selected), saved=lastSize(n);
  const cover=n?.status.peers[0]?.deviceId?covers.get(keyFor(n))?.size:null;
  const config=n?.status.projection?.video;
  const custom=config?.resolutionMode==='custom'?[config.width,config.height]:null;
  const live=n&&sessionId()===n.id&&['playing','stopping'].includes(phase());
  const size=(live?saved?.video||custom||cover:cover||saved?.video||custom)||[16,9];
  const ratio=String(size[0]/size[1]);
  if(stage.style.getPropertyValue('--projection-ratio')!==ratio)stage.style.setProperty('--projection-ratio',ratio);
 }

 function rememberSize(id, video) {
  const n=device(id);
  if(!connected(n)||!stage?.isConnected||selected!==id||phase()!=='playing'||!validSize(video))return;
  const key=keyFor(n), prior=lastSize(n);
  if(prior?.video[0]===video[0]&&prior.video[1]===video[1])return;
  const record={video};
  playbackSizes.set(key,record);
  sizeStage();
  try{localStorage.setItem(sizeSetting(key),JSON.stringify(record));}catch{}
 }

 function phase() {
  if (endedSession && endedSession===sessionId()) return 'idle';
  const player = workspaceState?.projectionMoonlight;
  if (transition) return transition.phase;
  if (endingSession) return 'stopping';
  if (!player?.networkId) return 'idle';
  if (player.stopping) return 'stopping';
  return player.opened ? 'playing' : 'starting';
 }

 async function deviceApi(path,body){
  const reply=await api('/api/projection/'+path,body);
  if(!reply.ok)throw Error(reply.error||'设备操作未完成');
  return reply.value;
 }

 function updateCover(){
  for(const [key,item] of covers){
   const n=device(item.id);
   if(!connected(n)||key!==keyFor(n))covers.delete(key);
  }
  const img=$('projection-cover'),n=device(selected);
  if(!img)return;
  const revision=n?.status.projection?.coverRevision;
  const key=usable(n)?keyFor(n):'';
  if(page!=='projection'||!connected(n)||img.dataset.key!==key){
   img.hidden=true;img.removeAttribute('src');img.dataset.key=key;
  }
  if(page!=='projection'||!connected(n))return;
  let item=covers.get(key);
  const locked=selected===sessionId()&&['playing','stopping'].includes(phase());
  if(!locked&&revision&&item?.revision!==revision&&!item?.frozen){
   item={id:n.id,revision,url:item?.url,size:item?.size,next:0};
   covers.set(key,item);
  }
  if(!item)return;
  const paint=()=>{
   if(!img.isConnected||!connected(device(n.id))||covers.get(key)!==item||selected!==n.id||page!=='projection'||!item.url)return;
   if(img.getAttribute('src')!==item.url)img.src=item.url;
   img.hidden=false;
   if(img.complete&&validSize([img.naturalWidth,img.naturalHeight])){
    item.size=[img.naturalWidth,img.naturalHeight];
    sizeStage();
   }
  };
  paint();
  if(locked||item.frozen||!revision||item.loaded||item.loading||Date.now()<item.next||!liveTools(n))return;
  item.loading=true;
  deviceApi('cover',identity(n)).then(preview=>{
   if(preview?.image&&covers.get(key)===item){
    item.url='data:image/'+(preview.image.startsWith('/9j/')?'jpeg':'bmp')+';base64,'+preview.image;
    item.loaded=true;
    paint();
   }
  }).catch(()=>{}).finally(()=>{item.loading=false;item.next=Date.now()+3000;});
 }

 function handoff(id,reply){
  const n=device(id),img=$('projection-cover');
  if(!connected(n)||id!==selected||!img)return;
  const key=keyFor(n), revision=n.status.projection.coverRevision;
  // Invalidate even still-in-flight cover requests. Only the exact frame from
  // this viewer, or a new preview generation, may replace the frozen child.
  const item={id,revision,next:0,loaded:true,size:reply.video};
  if(reply.frame?.startsWith('/9j/')){
   item.url='data:image/jpeg;base64,'+reply.frame;
   item.frozen=true;
  }else{
   img.hidden=true;img.removeAttribute('src');
  }
  covers.set(key,item);
 }

 function stageStatus(pending, hint) {
  if(pending==='starting'||pending==='stopping'){
   const message=pending==='starting'?'正在准备串流':'正在结束';
   return `<p id="projection-stage-status" class="projection-progress" role="status">${message}<span class="projection-progress-dots" aria-hidden="true">...</span></p>`;
  }
  const message=hint||workspaceState?.projectionMoonlight?.error;
  return message?`<p id="projection-stage-status" role="status">${esc(message)}</p>`:'';
 }

 function afterRender() {
  if (!desktop) return;
  projectionKeys.hydrate(workspaceState?.deviceSettings?.projectionShortcuts);
  if(page!=='projection'&&!transition&&endingSession&&!workspaceState?.projectionMoonlight?.networkId)endingSession='';
  if (endedSession&&workspaceState?.projectionMoonlight?.networkId!==endedSession) endedSession='';
  if (presentedSession!==sessionId())presentedSession='';
  const player=workspaceState?.projectionMoonlight;
  if(player?.stopping&&player.networkId!==endedSession)endingSession=player.networkId;
  dockState();
  updateTransfer();
  void updateCover();
  const next = $('projection-stage');
  if (next !== stage) {
   resize.disconnect();
   stage = next;
   if (stage) {
    resize.observe(stage);
    $('projection-cover')?.addEventListener('load',updateCover);
   }
  }
  sizeStage();
  const active = page === 'projection' && !!sessionId();
  if (active && !poll) poll = setInterval(schedule, 100);
  if (!active && poll) { clearInterval(poll); poll = 0; }
  if (active) schedule();
  else if (surfacePlaced) void sync().catch(() => {});
 }

 function updateTransfer() {
  const jobs = workspaceState?.projectionTransfers || (workspaceState?.projectionTransfer ? [workspaceState.projectionTransfer] : []);
  if (typeof projectionFiles !== 'undefined') projectionFiles.update(jobs);
  for (const job of jobs) {
   if (job.active || completedJobs.has(job.job.id)) continue;
   completedJobs.add(job.job.id);
   if (observedJobs && page === 'projection' && job.job.record === selected) notify(job.message);
  }
  if (workspaceState) observedJobs = true;
  while (completedJobs.size > 64) completedJobs.delete(completedJobs.values().next().value);
  const container = $('projection-transfer');
  if (!container) return;
  const transfer = jobs.find(job => job.active && job.job.record === selected);
  const visible = !!transfer;
  const markup = visible ? `<p role="status">${esc(transfer.message)}${transfer.count ? ` · ${esc(transfer.name)} · ${transfer.item}/${transfer.count}` : ''}</p>
   ${transfer.destination ? `<p>${transfer.download?'本机保存位置':'对机保存位置'} · ${esc(transfer.destination)}</p>` : ''}
   ${transfer.active && transfer.count ? `<progress value="${Number(transfer.bytes) || 0}" max="${Math.max(1, Number(transfer.size) || 1)}" aria-label="文件传输进度"></progress><button class="btn compact" data-ui-action="projection-files-cancel" data-job="${esc(transfer.job.id)}">取消传输</button>` : ''}` : '';
  if (container.dataset.markup !== markup) {
   container.dataset.markup = markup;
   container.innerHTML = markup;
  }
 }

 const resize = desktop ? new ResizeObserver(schedule) : null;

 function placement() {
  const id = sessionId();
  if (!id || id===endedSession || !stage?.isConnected || page !== 'projection' || document.hidden || expired) return null;
  const rect = stage.getBoundingClientRect();
  if (rect.width < 1 || rect.height < 1 || rect.bottom<=0 || rect.right<=0 ||
      rect.top>=window.innerHeight || rect.left>=window.innerWidth) return null;
  const ratio = window.devicePixelRatio;
  const x = Math.round(rect.left * ratio);
  const y = Math.round(rect.top * ratio);
  const width = Math.round(rect.right * ratio) - x;
  const height = Math.round(rect.bottom * ratio) - y;
  const radius = Math.round(parseFloat(getComputedStyle(stage).borderTopLeftRadius) * ratio);
  const dialogs=[...document.querySelectorAll('dialog[open]')];
  const overlays=dialogs.slice();
  let dockTab=null;
  if(phase()==='playing'&&!captured){
   if(sidebar.getBoundingClientRect().right>0)overlays.push(sidebar);
   if(!handle.hidden&&!dialogs.length){
    const b=handle.getBoundingClientRect();
    const left=Math.round(b.left*ratio)-(expanded?Math.ceil(ratio):0);
    dockTab={x:left,y:Math.round(b.top*ratio),width:Math.round(b.right*ratio)-left,
     height:Math.round(b.height*ratio),open:expanded,light:document.documentElement.dataset.theme==='light'};
    if(!handle.classList.contains('native-tab'))overlays.push(handle);
   }
  }
  const cutouts=overlays.map(dialog=>{
   const b=dialog.getBoundingClientRect();
   return {left:Math.floor(b.left*ratio)-x,top:Math.floor(b.top*ratio)-y,
    right:Math.ceil(b.right*ratio)-x,bottom:Math.ceil(b.bottom*ratio)-y};
  });
  const active=device(sessionId());
  return {x,y,width,height,
   radius,cutouts,dockTab,showViewer:connected(active),
   acceptInput:phase()==='playing'&&!dialogs.length,files:!!(liveTools(active)&&active.status.projection.files),showStats:statsEnabled(id),
   statsFontPx:Math.min(72,Math.max(9,Math.round(12*ratio*(active?.status.projection?.statsScale??125)/100))),hotkeys:projectionKeys.values};
 }

 function sync(wantFullscreen = null, capture = false) {
  if (!desktop) return Promise.resolve(null);
  const next = requests.then(async () => {
   const area = placement();
   const id = sessionId();
   if (!area && !surfacePlaced) return null;
   if (area) surfacePlaced = true;
   if(area&&capture)area.capture=true;
   const reply = await window.conwuProjectionSurface(area, false, wantFullscreen);
   surfacePlaced = !!area;
   const nativeTab=!!reply?.nativeDock;
   if(nativeTab!==handle.classList.contains('native-tab')){
    handle.classList.toggle('native-tab',nativeTab);
    schedule();
   }
   fullscreen = !!reply?.fullscreen;
   if(area?.showViewer&&id===sessionId()&&id!==presentedSession&&reply?.attached&&validSize(reply.video)&&!reply.ended){
    presentedSession=id;
    const n=device(id),img=$('projection-cover');
    if(connected(n)&&selected===id&&img){
     // Retire the pre-stream image as soon as real pixels cover it. Losing
     // the viewer during teardown must not uncover an older desktop.
     covers.set(keyFor(n),{id,revision:n.status.projection.coverRevision,size:reply.video,loaded:true});
     img.hidden=true;
     img.removeAttribute('src');
    }
    if(phase()==='starting')catchUp(id,false);
   }
   if(area&&id===sessionId()&&phase()==='playing'){
    if(typeof reply?.stats==='boolean'&&area.showStats===statsEnabled(id)&&reply.stats!==area.showStats)setStats(id,reply.stats);
    if(captured!==!!reply?.captured||reply?.dock){
     captured=!!reply?.captured;
     if(captured)expanded=false;
     else if(reply?.dock)expanded=!expanded;
     paintDock();schedule();
    }
   }
   const endedWithoutWindow=endingSession===id&&!reply?.attached&&
    !transition&&workspaceState?.projectionMoonlight?.networkId!==id;
   if (area && (reply?.ended||endedWithoutWindow) && id===sessionId()) {
    // Replace the ending UI underneath the frozen window before closing it.
    handoff(id,reply);
    endedSession=id;
    presentedSession='';
    endingSession='';
    render();
    const cover=$('projection-cover');
    if(cover?.src)await Promise.race([cover.decode().catch(()=>{}),new Promise(resolve=>setTimeout(resolve,500))]);
    await new Promise(resolve=>{
     const deadline=setTimeout(resolve,100);
     requestAnimationFrame(()=>requestAnimationFrame(()=>{clearTimeout(deadline);resolve();}));
    });
    await window.conwuProjectionSurface(null, true);
    fullscreen=false;
    surfacePlaced=false;
    catchUp(id,true);
    return null;
   }
   if(area&&reply?.stopping&&id===sessionId()&&!endingSession){
    endingSession=id;
    render();
   }
   if(area?.showViewer&&id===sessionId()&&reply?.video)rememberSize(id,reply.video);
   return area;
  });
  requests = next.catch(() => {});
  return next;
 }

 let scheduled = false, dirty = false;
 function schedule() {
  if (scheduled){dirty=true;return;}
  if (frame) return;
  frame = requestAnimationFrame(() => {
   frame = 0;
   scheduled = true;
   void sync().catch(() => {}).finally(() => { scheduled = false;if(dirty){dirty=false;schedule();} });
  });
 }

 async function toggleFullscreen() {
  if(phase()!=='playing')return;
  await sync(!fullscreen);
 }

 function updateBrand() {
  if (!desktop) return;
  const projection = page === 'projection';
  const label = projection ? '切换到 ConWU 组网' : '切换到 Projection 远控';
  sidebar.dataset.mode=projection?'projection':'network';
  document.body.classList.toggle('projection-mode',projection);
  switcher.setAttribute('aria-label', label);
  switcher.setAttribute('aria-pressed', String(projection));
  switcher.title = label;
 }

 function enter() {
  if (page !== 'projection') {
   lastNetworkPage = page;
   navigate('projection');
  }
 }

 if (desktop) {
  switcher.disabled = false;
  // A second click may arrive while the new sidebar is sliding in. Keep
  // the last requested mode and run only one set of animations at a time.
  let requestedProjection=null, modeAnimations=[];
  const animateMode=()=>!document.hidden&&!matchMedia('(prefers-reduced-motion: reduce)').matches&&sidebar.animate;
  const panels=()=>[...sidebar.children].filter(el=>el!==switcher&&el!==handle&&el.getClientRects().length);
  const shift=(distance,opacity)=>({transform:'translateY('+distance+'px)',opacity});
  async function playMode(animations){
   modeAnimations=animations;
   try{await Promise.allSettled(animations.map(a=>a.finished));}
   finally{animations.forEach(a=>a.cancel());modeAnimations=[];}
  }
  switcher.addEventListener('click',async ()=>{
   if(requestedProjection!==null){
    requestedProjection=!requestedProjection;
    return;
   }
   requestedProjection=page!=='projection';
   try{
    while(requestedProjection!==(page==='projection')){
     const entering=requestedProjection,direction=entering?1:-1;
     const before=sidebar.getBoundingClientRect().width;
     if(animateMode()){
      await playMode(panels().map(el=>el.animate([shift(0,1),shift(-direction*22,0)],
       {duration:125,easing:'ease-in',fill:'forwards'})));
     }
     const changed=requestedProjection===entering;
     if(changed){
      if(entering)enter();else navigate(lastNetworkPage);
     }
     if(animateMode()){
      const after=sidebar.getBoundingClientRect().width;
      const options={duration:changed?290:125,easing:'cubic-bezier(.2,.78,.23,1)'};
      const offset=direction*(changed?32:-22);
      const motion=panels().map(el=>el.animate([shift(offset,0),shift(0,1)],options));
      if(before!==after)motion.push(sidebar.animate([{width:before+'px'},{width:after+'px'}],options));
      await playMode(motion);
     }
    }
   }finally{
    requestedProjection=null;
    schedule();
   }
  });
  for (const event of ['resize','scroll','focus','pageshow']) window.addEventListener(event,schedule,{passive:true});
  document.addEventListener('visibilitychange',()=>{
   if(document.hidden){
    modeAnimations.forEach(a=>a.cancel());
    void sync().catch(()=>{});
   }else schedule();
  });
  new MutationObserver(schedule).observe(document.body, {subtree:true, attributes:true, attributeFilter:['open']});
  handle.addEventListener('click',()=>setDock(!expanded));
  document.addEventListener('transitionrun',followMotion);
  document.addEventListener('transitionend',e=>{if(e.target===sidebar||e.target.tagName==='DIALOG')schedule();});
  window.addEventListener('keydown',event=>{
   if(page!=='projection'||phase()!=='playing'||document.querySelector('dialog[open]')||event.repeat||event.isComposing)return;
   const action=projectionKeys.match(event);
   if(action<0)return;
   event.preventDefault();
   const id=sessionId();
   if(action===0){expanded=false;paintDock();void sync(null,true).catch(error=>notify(error.message));}
   if(action===1)setDock(!expanded);
   if(action===2)void toggleFullscreen().catch(error=>notify(error.message));
   if(action===3)void stopMoonlight(id).catch(error=>notify(error.message));
   if(action===4)setStats(id,!statsEnabled(id));
  });
  updateBrand();
 }

 function view(devices, ready) {
  const active=sessionId();
  const entries=devices.filter(n=>n.status.networkDirect&&n.status.projection&&!n.status.networkRevoked&&n.status.peers[0]?.deviceId);
  const current=entries.find(n=>n.id===active)||entries.find(n=>n.id===selected)||entries[0];
  const pending=current&&current.id===active?phase():'idle';
  selected=current?.id||'';
  $('projection-count').textContent=entries.length;
  const cards=entries.map(n=>{
   const peer=n.status.peers[0],p=n.status.projection;
   const name=peer.name||n.name, id=esc(n.id), chosen=selected===n.id;
   const playing=chosen&&pending==='playing', stopping=chosen&&pending==='stopping';
   const state=playing?'串流中':stopping?'正在结束':chosen&&pending==='starting'?'正在连接':online&&peer.connected?'已直连':'未在线';
   const enabled=online&&ready(p,peer)&&workspaceState?.projectionEmbedded;
   const action=playing?'projection-moonlight-stop':desktop?'projection-moonlight':'projection-open-desktop';
   const button=playing||stopping?'停止':'开始';
   const canSend=liveTools(n)&&p.files;
   return `<article class="projection-peer${chosen?' chosen':''}">
    <div class="peer-row">
     <button class="peer-choose" title="${esc(name)}" type="button" data-ui-action="projection-select-device" data-network="${id}" aria-pressed="${chosen}" ${active&&active!==n.id?'disabled':''}>
      ${icon('monitor')}<span><strong>${esc(name)}</strong><span class="peer-status"><i class="dot ${online&&peer.connected?'good':''}"></i>${state}</span></span>
     </button>
     ${chosen?`<button type="button" class="projection-session ${playing||stopping?'stop':'start'}" data-ui-action="${action}" data-network="${id}" ${playing||!active&&enabled?'':'disabled'} title="${button}串流">${icon(playing||stopping?'stop':'start')}${button}</button>`:''}
    </div>
    ${chosen?`<div class="projection-actions">
     <button type="button" data-ui-action="projection-settings" data-network="${id}">${icon('settings')}设置</button>
     <button type="button" data-ready="${canSend}" data-ui-action="projection-file-browser" data-network="${id}" ${canSend?'':'disabled'}>${icon('folder')}文件互传</button>
     ${playing?`<button type="button" data-ui-action="projection-fullscreen" title="${projectionKeys.hint(2)}">${icon('expand')}全屏</button>`:''}
    </div>`:''}
   </article>`;
  }).join('');
  if(deviceList.dataset.signature!==cards){
   const focused=deviceList.contains(document.activeElement)?document.activeElement.dataset:null;
   const top=deviceList.scrollTop;
   deviceList.innerHTML=cards;
   deviceList.dataset.signature=cards;
   if(focused)[...deviceList.querySelectorAll('button')].find(b=>b.dataset.uiAction===focused.uiAction&&b.dataset.network===focused.network)?.focus({preventScroll:true});
   deviceList.scrollTop=top;
  }
  const hint=!current?'请先在 ConWU 中配对设备':!workspaceState?.projectionEmbedded?'当前安装缺少同窗播放组件':
    !current.status.projection.authorized?'请在设置中允许远控':'';
  const status=pending==='playing'?'':stageStatus(pending,hint);
  // Keep the same image element through ordinary status refreshes and teardown.
  const message=$('projection-message');
  if(message){
   if(message.dataset.status!==status){message.innerHTML=status;message.dataset.status=status;}
   return null;
  }
  return `<section class="projection-page" aria-label="Projection">
   <div class="projection-stage" id="projection-stage"><img id="projection-cover" class="projection-cover" alt="" hidden><div id="projection-message">${status}</div></div>
   <div class="projection-transfer" id="projection-transfer"></div></section>`;
 }

 async function connectMoonlight(id, peer) {
  if (!desktop) return openDesktop();
  if (!workspaceState?.projectionEmbedded) {
   throw Error('此安装需要更新支持内嵌播放的 Projection 组件。');
  }
  if(sessionId())return;
  const target=device(id);
  if(!connected(target)||target.status.peers[0].deviceId!==peer.deviceId)throw Error('设备已变化，请重新选择。');
  endedSession='';
  selected = id;
  const prior=covers.get(keyFor(target));
  if(prior)prior.frozen=false;
  transition={id,phase:'starting'};
  enter();
  if (page === 'projection') render();
  window.scrollTo(0, 0);
  try {
   if (!await sync()) throw Error('Projection 播放区尚未显示，请返回页面后重试。');
   await command('projection-connect', {networkId:id, deviceId:peer.deviceId, embedded:true}, true);
  } finally {transition=null;render();}

 }

 async function stopMoonlight(id) {
  if(phase()!=='playing'||sessionId()!==id)return;
  transition={id,phase:'stopping'};
  endingSession=id;
  render();
  try {
   await command('projection-stop',{networkId:id},true);
  } catch(error){
   if(endingSession===id&&!workspaceState?.projectionMoonlight?.stopping)endingSession='';
   throw error;
  } finally {transition=null;render();}
 }

 async function openDesktop() {
  await command('projection-open-desktop', {}, true);
 }

 function selectDevice(id) {
  const network = workspaceState?.networks?.find(network=>network.id===id);
  if (!network || sessionId()) return;
  selected = id;
  render();
 }

 return {desktop, view, afterRender, updateBrand, updateCover, sessionId, phase, connectMoonlight, stopMoonlight, openDesktop, selectDevice, toggleFullscreen, statsEnabled, setStats};
})();
