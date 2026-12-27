'use strict';
const form=document.querySelector('form[data-action]'),message=document.querySelector('#message');
const query=location.search.slice(1),params=new URLSearchParams(query),signed=params.has('sig');
if(form)form.addEventListener('submit',async e=>{
 e.preventDefault();const data=Object.fromEntries(new FormData(form));let route,body;const action=form.dataset.action;
 if(action==='login'){route='sign-in/email';body=data;if(signed)body.oauth_query=query;}
 if(action==='consent'){route='oauth2/consent';body={accept:e.submitter?.value==='yes',oauth_query:query};}
 const buttons=[...form.querySelectorAll('button')];buttons.forEach(b=>b.disabled=true);message.textContent='';
 try{const response=await fetch('/api/auth/'+route,{method:'POST',headers:{'content-type':'application/json','accept':'application/json'},body:JSON.stringify(body),redirect:'error'});const result=await response.json().catch(()=>({}));if(!response.ok){message.textContent='La demande a échoué. Vérifiez vos informations ou recommencez depuis votre application.';return;}
 if((action==='login'||action==='consent')&&result.redirect&&typeof result.url==='string'){location.assign(result.url);return;}
 if(action==='login')message.textContent='Connexion réussie.';
 }catch{message.textContent='Service indisponible ou demande expirée.';}finally{buttons.forEach(b=>b.disabled=false);}
});
