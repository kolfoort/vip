const base=location.pathname.startsWith('/admin/')?'/admin/':'/';
const login=base==='/admin/'?'/admin/login.html':'/client-login.html';
const error=document.getElementById('access-error'),shell=document.getElementById('sales-app');
async function start(){
 const [{portalStorage},{config},{createClient}]=await Promise.all([import(base+'portal-session.js?v=20261203'),import(base+'portal-config.js'),import('https://esm.sh/@supabase/supabase-js@2.102.0')]);
 const db=createClient(config.url,config.publishableKey,{auth:{storage:portalStorage,persistSession:true,autoRefreshToken:true,detectSessionInUrl:true}});
 const result=await db.auth.getSession();if(result.error)throw result.error;const session=result.data.session;if(!session){showLogin();return;}
 const security=await db.rpc('my_portal_security');if(security.error)throw security.error;if(!security.data?.active||!security.data.allowed){showLogin();return;}
 const member=await db.from('portal_members').select('user_id,is_admin,active').eq('user_id',session.user.id).maybeSingle();if(member.error)throw member.error;if(!member.data?.active||!member.data.is_admin)throw Error('Alleen toegankelijk voor actieve administratiebeheerders.');
 window.SALES_USER_ID=session.user.id;
 db.auth.onAuthStateChange(event=>{if(event==='SIGNED_OUT'){shell.hidden=true;showLogin()}});
 document.getElementById('sales-signout').onclick=async()=>{const r=await db.auth.signOut();if(r.error)error.textContent=r.error.message;else location.href=login};
 error.hidden=true;shell.hidden=false;await import('./app.mjs?v=20261203-unified');
}
function showLogin(){shell.hidden=true;error.innerHTML='<h1>Administratie openen</h1><p>Log in met je bestaande administratieaccount en authenticator. Open daarna Verkoop & commissies vanuit het menu.</p><a class="btn" href="'+login+'">Naar inloggen</a>';}
start().catch(e=>{shell.hidden=true;error.textContent='De administratie kon niet worden geopend. '+(e.message||'Probeer opnieuw.');});
