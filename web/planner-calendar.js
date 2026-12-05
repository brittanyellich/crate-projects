function renderPlannerCalendar(container, plan, calendarEvents, { agenda = false, remove } = {}) {
 const groups=[[calendarEvents,'Calendar event','events'],[plan?.scheduleItems,'Schedule item','scheduleItems'],[plan?.timeBlocks,'Focus block','timeBlocks']];
 const time=new Intl.DateTimeFormat(undefined,{hour:'numeric',minute:'2-digit'});
 const entries=groups.flatMap(([items,kind,field])=>(items||[]).map((item,index)=>({...item,kind,field,index,startAt:new Date(item.start),endAt:new Date(item.end)})))
  .filter(item=>Number.isFinite(+item.startAt)&&Number.isFinite(+item.endAt)).sort((a,b)=>a.startAt-b.startAt);
 const text=(tag,value)=>Object.assign(document.createElement(tag),{textContent:value});
 container.replaceChildren();
 if(!entries.length){container.append(text('div','Nothing scheduled for this day.'));return;}
 if(agenda){
 const agendaList=document.createElement('ol');agendaList.className='planner-agenda';
 for(const item of entries){
  const row=text('li',''), title=item.title||item.label;
  row.className='agenda-row';
  const clock=text('time',time.format(item.startAt));
  clock.dateTime=item.start;
  const card=text('article','');card.className='agenda-event';card.dataset.kind=item.field;
  const body=text('div','');body.append(text('strong',title),text('small',time.format(item.startAt)+' – '+time.format(item.endAt)+' · '+item.kind));
  if(item.description)body.append(text('small',item.description));
  try{
   const url=new URL(item.link);
   if(['http:','https:'].includes(url.protocol)&&!url.username&&!url.password){
    const link=text('a','Join');link.href=url.href;link.target='_blank';link.rel='noopener noreferrer';
    link.setAttribute('aria-label','Join '+title);body.append(link);
   }
  }catch{}
  card.append(body);
  if(remove){
   const control=text('button','×');control.type='button';control.className='agenda-remove';
   control.setAttribute('aria-label','Delete '+title);
   control.onclick=()=>remove(item);
   card.append(control);
  }
  row.append(clock,card);agendaList.append(row);
 }
 container.append(agendaList);return;
 }
 const startHour=Math.min(8,...entries.map(item=>item.startAt.getHours()));
 const endHour=Math.max(18,...entries.map(item=>item.endAt.getHours()+1));
 const grid=document.createElement('div');grid.className='calendar-grid';
 for(let hour=startHour;hour<endHour;hour++){
  const row=text('div',time.format(new Date(2000,0,1,hour)));
  row.className='calendar-hour';grid.append(row);
  const events=entries.filter(item=>item.startAt.getHours()===hour);
  const slot=document.createElement('div');slot.className='calendar-slot';
  for(const item of events){
   const event=document.createElement('article');event.className='calendar-event';event.tabIndex=0;
   const title=item.title||item.label;
   const range=time.format(item.startAt)+' – '+time.format(item.endAt);
   event.append(text('strong',title));
   const detail=text('div',range+' · '+item.kind+(item.description?' · '+item.description:''));
   detail.className='calendar-detail';event.append(detail);
   try{
    const url=new URL(item.link);
    if(['http:','https:'].includes(url.protocol)&&!url.username&&!url.password){
     const link=text('a','Link');link.href=url.href;link.target='_blank';link.rel='noopener noreferrer';
     link.setAttribute('aria-label','Link for '+title);event.append(link);
    }
   }catch{}
   slot.append(event);
  }
  grid.append(slot);
 }
 container.append(grid);
}
