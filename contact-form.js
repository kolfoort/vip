import {config} from './public-enquiry-config.js';
const form=document.querySelector('.vip-enquiry-form');
if(form){
 const texts=await fetch('/contact-form-text.json').then(r=>r.json());
 const language=form.dataset.language||'en',t=texts[language]||texts.en;
 const button=form.querySelector('button[type=submit]'),status=form.querySelector('[role=status]');
 form.addEventListener('submit',async event=>{
  event.preventDefault();if(!form.reportValidity()||button.disabled)return;
  const values=Object.fromEntries(new FormData(form));
  button.disabled=true;button.textContent=t.sending;status.textContent='';status.dataset.state='';
  try{
   const response=await fetch(config.url+'/functions/v1/vip-public-enquiry',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+config.functionKey,'apikey':config.functionKey},body:JSON.stringify({...values,language})});
   if(!response.ok)throw Error('delivery');
   form.reset();status.textContent=t.success;status.dataset.state='success';
  }catch{status.textContent=t.error;status.dataset.state='error';}
  finally{button.disabled=false;button.textContent=t.send;}
 });
}
