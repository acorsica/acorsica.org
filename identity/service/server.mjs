import { DatabaseSync } from 'node:sqlite';
import { readFileSync,statSync } from 'node:fs';
import { resolve } from 'node:path';
import nodemailer from 'nodemailer';
import { createIdentity } from './provider.mjs';
import { identityServer } from './http.mjs';
process.umask(0o077);
function config(name){const v=process.env[name];if(!v)throw Error('Missing configuration: '+name);return v;}
function secretFile(name){const p=config(name);if((statSync(p).mode&0o077)!==0)throw Error('Secret file must not be group/world accessible: '+name);return readFileSync(p,'utf8').trim();}
const origin=config('IDENTITY_ORIGIN'),secret=secretFile('IDENTITY_SECRET_FILE'),resources=JSON.parse(config('IDENTITY_RESOURCES'));
const databasePath=resolve(config('IDENTITY_DATABASE'));
let smtp;try{smtp=new URL(secretFile('IDENTITY_SMTP_URL_FILE'));}catch{throw Error('Invalid SMTP credential file');}if(!['smtps:','smtp:'].includes(smtp.protocol))throw Error('Invalid SMTP transport');
const mail=nodemailer.createTransport(smtp.href,{requireTLS:true,connectionTimeout:10000,greetingTimeout:10000,socketTimeout:20000});
const from=config('IDENTITY_MAIL_FROM');const brand=process.env.IDENTITY_BRAND||'Identity';
const database=new DatabaseSync(databasePath);database.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
const auth=await createIdentity({origin,database,secret,resources,migrate:true,sendMail:async ({to,kind,url})=>{await mail.sendMail({from,to,subject:kind==='verification'?'Vérification de votre identité':'Récupération de votre identité',text:`${brand}\n\n${url}\n\nSi vous n'êtes pas à l'origine de cette demande, ignorez ce message.`});}});
const server=identityServer({auth,origin,secret,brand});const port=Number(process.env.IDENTITY_PORT||'8768');if(!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid port');
server.listen(port,'127.0.0.1',()=>console.log('identity listening on loopback',port));
const stop=()=>server.close(()=>{database.close();mail.close();});process.once('SIGINT',stop);process.once('SIGTERM',stop);
