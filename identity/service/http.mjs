import { createServer } from 'node:http';
import { toNodeHandler, fromNodeHeaders } from 'better-auth/node';
import { verifyOAuthQueryParams } from '@better-auth/oauth-provider';
import { readFileSync } from 'node:fs';
const script=readFileSync(new URL('./ui.js',import.meta.url));
const escape=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const field=(name,label,type='text')=>`<label>${label}<input name="${name}" type="${type}" required autocomplete="${name==='password'?'current-password':name}"></label>`;
const password=(autocomplete='new-password')=>`<label>Mot de passe<input name="password" type="password" minlength="8" autocomplete="${autocomplete}" required></label>`;
export function identityServer({auth,origin,secret,brand='Identity',registry}) {
 const canonical=new URL(origin);const handler=toNodeHandler(auth);
 const server=createServer(async(req,res)=>{
  const send=(status,body,type='text/plain; charset=utf-8')=>{res.writeHead(status,{'content-type':type,'cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"});res.end(body);};
  try {
   if(req.headers.host!==canonical.host || !req.url?.startsWith('/') || req.url.startsWith('//')) return send(400,'Invalid host or path');
   // The listener is loopback-only. The canonical configured origin wins over incoming proxy headers.
   req.headers['x-forwarded-proto']=canonical.protocol.slice(0,-1);delete req.headers['x-forwarded-host'];
   const url=new URL(req.url,origin);if(url.origin!==origin)return send(400,'Invalid origin');
   if(url.pathname.startsWith('/api/auth/')||url.pathname.startsWith('/.well-known/')) return await handler(req,res);
   if(req.method!=='GET')return send(405,'Method not allowed');
   if(url.pathname==='/health'){if(registry)await registry.ready();return send(200,JSON.stringify({status:'ok'}),'application/json');}
   if(url.pathname==='/me'&&registry){
    const session=await auth.api.getSession({headers:fromNodeHeaders(req.headers),query:{disableCookieCache:true}});
    if(!session?.user?.emailVerified)return send(401,'Authentification requise');
    const identity=await registry.getIdentity(session.user.id);
    return send(identity?200:404,JSON.stringify(identity?{code:identity.code,issuer:identity.issuer}:{error:'identity_not_enrolled'}),'application/json');
   }
   if(url.pathname==='/ui.js')return send(200,script,'text/javascript; charset=utf-8');
   const q=url.search.slice(1),signed=Boolean(q&&url.searchParams.has('sig'));
   if((url.pathname==='/consent'||signed)&&!await verifyOAuthQueryParams(q,secret))return send(400,'Autorisation expirée ou invalide. Recommencez depuis votre application.');
   let content;
   switch(url.pathname){
    case '/': content='<p>Une identité, plusieurs applications.</p><p><a href="/login">Se connecter</a> · <a href="/signup">Créer un compte</a> · <a href="/recover">Récupérer un compte</a></p>';break;
    case '/login': content=`<form data-action="login">${field('email','Adresse électronique','email')}${password('current-password')}<button>Se connecter</button></form><p><a id="signup" href="/signup">Créer un compte</a> · <a href="/recover">Mot de passe oublié</a></p>`;break;
    case '/signup': content=`<form data-action="signup">${field('name','Nom')}${field('email','Adresse électronique','email')}${password()}<button>Créer mon identité</button></form><p>La vérification de votre adresse électronique est nécessaire.</p><p><a href="/login${signed?'?'+escape(q):''}">Revenir à la connexion</a></p>`;break;
    case '/recover': content=`<form data-action="recover">${field('email','Adresse électronique','email')}<button>Demander un lien de récupération</button></form>`;break;
    case '/reset': content=`<form data-action="reset">${password()}<button>Changer le mot de passe</button></form>`;break;
    case '/consent': content=`<p>Application cliente : <strong>${escape(url.searchParams.get('client_id')||'')}</strong></p><p>Ressource : ${escape(url.searchParams.get('resource')||'')}</p><p>Accès demandé : ${escape(url.searchParams.get('scope')||'')}</p><form data-action="consent"><button name="accept" value="yes">Autoriser</button> <button name="accept" value="no">Refuser</button></form><p>Cette autorisation ne constitue pas un mandat COP.</p>`;break;
    default:return send(404,'Not found');
   }
   send(200,`<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(brand)}</title><style>body{font:17px system-ui;max-width:38rem;margin:4rem auto;padding:0 1rem;color:#172d32}label{display:block;margin:1rem 0}input{display:block;box-sizing:border-box;width:100%;padding:.7rem;font:inherit}button{padding:.75rem 1rem;font:inherit;cursor:pointer}a{color:#17665b}#message{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>${escape(brand)}</h1>${content}<p id="message" role="status" aria-live="polite"></p><script src="/ui.js" defer></script></html>`,'text/html; charset=utf-8');
  } catch {if(!res.headersSent)send(500,'Service indisponible');else res.end();}
 });
 server.requestTimeout=15000;server.headersTimeout=10000;
 return server;
}
