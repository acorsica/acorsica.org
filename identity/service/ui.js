'use strict';
const form=document.querySelector('form[data-action]'),message=document.querySelector('#message');
const query=location.search.slice(1),params=new URLSearchParams(query),signed=params.has('sig');
const signup=document.querySelector('#signup');if(signup&&signed)signup.href='/signup?'+query;
if(form)form.addEventListener('submit',async e=>{
 e.preventDefault();const data=Object.fromEntries(new FormData(form));let route,body;const action=form.dataset.action;
 if(action==='login'){route='sign-in/email';body=data;if(signed)body.oauth_query=query;}
 if(action==='signup'){route='sign-up/email';body={...data,callbackURL:location.origin+'/login'};}
 if(action==='recover'){route='request-password-reset';body={...data,redirectTo:location.origin+'/reset'};}
 if(action==='reset'){route='reset-password';body={newPassword:data.password,token:params.get('token')};}
 if(action==='consent'){route='oauth2/consent';body={accept:e.submitter?.value==='yes',oauth_query:query};}
 const buttons=[...form.querySelectorAll('button')];buttons.forEach(b=>b.disabled=true);message.textContent='';
 try{const response=await fetch('/api/auth/'+route,{method:'POST',headers:{'content-type':'application/json','accept':'application/json'},body:JSON.stringify(body),redirect:'error'});const result=await response.json().catch(()=>({}));if(!response.ok){message.textContent='La demande a échoué. Vérifiez vos informations ou recommencez depuis votre application.';return;}
 if((action==='login'||action==='consent')&&result.redirect&&typeof result.url==='string'){location.assign(result.url);return;}
 if(action==='signup')message.textContent='Vérifiez votre boîte électronique, puis revenez dans cet onglet pour vous connecter.';
 else if(action==='recover')message.textContent='Si le compte existe, un lien de récupération sera envoyé.';
 else if(action==='reset')message.textContent='Mot de passe modifié. Vous pouvez vous reconnecter.';
 else if(action==='login')message.textContent='Connexion réussie.';
 }catch{message.textContent='Service indisponible ou demande expirée.';}finally{buttons.forEach(b=>b.disabled=false);}
});
