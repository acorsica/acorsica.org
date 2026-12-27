// Test-only fixture setup. Never imported by the runtime. No network or proof bypass endpoint.
export async function fixtureAccount(auth,{name,email,password,verified=false}){
 const context=await auth.$context;
 const user=await context.internalAdapter.createUser({name,email,emailVerified:verified},{method:'email-password'});
 if(!user)throw Error('Fixture user not created');
 await context.internalAdapter.linkAccount({userId:user.id,providerId:'credential',accountId:user.id,password:await context.password.hash(password)});
 return user;
}
