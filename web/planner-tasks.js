function plannerTaskKey() {
 const alphabet='234567abcdefghijklmnopqrstuvwxyz';
 return '3'+Array.from(crypto.getRandomValues(new Uint8Array(12)),byte=>alphabet[byte&31]).join('');
}
function plannerChecklist(task, update) {
 const details=document.createElement('details');
 details.className='task-checklist';
 const summary=document.createElement('summary');
 const steps=task.checklist||[];
 summary.textContent=steps.length?'Subtasks · '+steps.filter(step=>step.done).length+'/'+steps.length:'Subtasks';
 details.append(summary);
 steps.forEach((step,index)=>{
  const label=document.createElement('label');
  const check=document.createElement('input');
  check.type='checkbox';check.checked=step.done;
  check.onchange=()=>{const done=check.checked;check.checked=step.done;update({...task,checklist:steps.map((entry,i)=>i===index?{...entry,done}:entry)});};
  label.append(check,' ',step.title);details.append(label);
 });
 const form=document.createElement('form'), input=document.createElement('input'), button=document.createElement('button');
 input.required=true;input.maxLength=256;input.placeholder='New subtask';input.setAttribute('aria-label','New subtask for '+task.title);
 button.textContent='Add subtask';form.append(input,button);details.append(form);
 form.onsubmit=event=>{
  event.preventDefault();const title=input.value.trim();
  if(title)update({...task,checklist:[...steps,{title,done:false}]});
 };
 return details;
}
function plannerWinStar(task, update) {
 const star=document.createElement('button');
 star.type='button';star.className='win-star';
 star.textContent=task.win?'★':'☆';
 star.setAttribute('aria-label','Mark '+task.title+' as a win');
 star.setAttribute('aria-pressed',String(Boolean(task.win)));
 star.onclick=()=>update({...task,win:!task.win});
 return star;
}
function plannerComplete(task, done, completedAt) {
 const record={...task,status:done?'done':'open'};
 if(done)record.doneAt=completedAt;
 else delete record.doneAt;
 return record;
}
