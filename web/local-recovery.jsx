import {passwordPolicyMessage} from './password-policy.mjs';
import React,{useEffect,useRef,useState} from 'react';
import {Button,InlineNotification,Layer,Modal,PasswordInput,Stack,TextInput} from '@carbon/react';
import {BackLabel} from './back-label.jsx';
import {api} from './live-api.mjs';

export const recoveryPath='/auth/local/recovery';
const tokenShape=/^[A-Za-z0-9_-]{43}$/;
export function readRecoveryLink() {
 const parts=location.hash.split('/');
 if(parts[0]!=='#'||parts[1]!=='local-recovery')return null;
 // Strip the credential before routing, loading data or interacting with the page.
 history.replaceState(null,'',location.pathname+location.search);
 const [, ,purpose,token]=parts;
 return parts.length===4&&['reset','verify','invite'].includes(purpose)&&tokenShape.test(token)
  ?{purpose,token}:{purpose:'invalid'};
}

function Message({children,kind='error'}) {
 return <InlineNotification lowContrast hideCloseButton kind={kind} title={children}/>;
}
function RecoveryPanel({title,children,brand}) {
 const heading=useRef(null);
 useEffect(()=>{heading.current?.focus({preventScroll:true});},[title]);
 return <div className="sign-in-page"><section className="sign-in-panel" aria-labelledby="recovery-heading">
  <Stack gap={5}>{brand}<h1 id="recovery-heading" ref={heading} tabIndex={-1}>{title}</h1>
   <div className="sign-in-form"><Layer><Stack gap={5}>{children}</Stack></Layer></div>
  </Stack>
 </section></div>;
}
export function RequestRecovery({onBack,available,checking}) {
 const [username,setUsername]=useState(''),[status,setStatus]=useState('idle');
 async function submit(event) {
  event.preventDefault();
  if(status==='busy'||!available)return;
  setStatus('busy');
  try{
   const result=await api(recoveryPath+'/request',{method:'POST',json:{username:username.trim()},csrf:false});
   if(result?.accepted!==true)throw new Error('Request not accepted');
   setUsername('');setStatus('accepted');
  }catch{setStatus('error');}
 }
 return <RecoveryPanel title="Reset password">
  {checking?<p role="status">Checking password recovery…</p>:!available?<Message kind="info">Password recovery is not available right now. Contact your administrator.</Message>:status==='accepted'?<Message kind="success">If this account has a verified recovery email, a reset link will be sent.</Message>:
   <form onSubmit={submit}><Stack gap={5}>
    <p>Enter the username for your local account. This only works if you have verified a recovery email.</p>
    {status==='error'&&<Message>The request could not be submitted. Try again later.</Message>}
    <TextInput id="recovery-username" labelText="Username" autoComplete="username" required minLength={3} maxLength={80}
     value={username} onChange={event=>setUsername(event.target.value)}/>
    <Button size="md" type="submit" disabled={status==='busy'||username.trim().length<3}>Send reset link</Button>
   </Stack></form>}
  <Button kind="ghost" size="md" onClick={onBack}><BackLabel>Back to sign in</BackLabel></Button>
 </RecoveryPanel>;
}

export function RecoveryLink({link,authenticated,available,onBack,onForgetToken}) {
 const [password,setPassword]=useState(''),[confirmation,setConfirmation]=useState(''),[status,setStatus]=useState('idle'),[passwordError,setPasswordError]=useState('');
 const isInvite=link.purpose==='invite',isReset=link.purpose==='reset'||isInvite,isVerify=link.purpose==='verify';
 const canSubmit=Boolean(link.token&&(available||isInvite)&&(isReset||isVerify));
 const mismatch=confirmation!==''&&password!==confirmation;
 async function submit(event) {
  event.preventDefault();
  if(status==='busy'||!canSubmit||(isReset&&(password.length<16||password!==confirmation)))return;
  setStatus('busy');
  const json=isReset?{token:link.token,new_password:password}:{token:link.token};
  setPassword('');setConfirmation('');setPasswordError('');
  try{
   const result=await api(recoveryPath+(isInvite?'/invite':isReset?'/redeem':'/confirm'),{method:'POST',json,csrf:false});
   if(result!==null)throw new Error('Unexpected recovery response');
   onForgetToken();setStatus('complete');
  }catch(error){
   const message=error.code==='PASSWORD_REUSE'?'Choose a different password from your current or initial password.':passwordPolicyMessage(error.code);
   if(isReset&&message){
    setPasswordError(message);setStatus('idle');requestAnimationFrame(()=>document.getElementById('reset-new')?.focus());
   }else{onForgetToken();setStatus('error');}
  }
 }
 return <RecoveryPanel title={isInvite?'Set up your Beacon account':isReset?'Set a new password':isVerify?'Verify recovery email':'Recovery link'}>
  {status==='complete'?<Message kind="success">{isInvite?'Account created. Sign in with your new password.':isReset?'Password changed. Sign in with your new password.':'Your recovery email is verified.'}</Message>:
   status==='error'?<Message>{isInvite?'This invitation could not be used. Contact your administrator for a new invitation.':isReset?'This reset link could not be used. Request a new link.':'This verification link could not be used. Start again from Account.'}</Message>:
   status==='busy'?<p role="status">Submitting…</p>:
   canSubmit?<form onSubmit={submit}><Stack gap={5}>
    {isReset?<><PasswordInput id="reset-new" labelText="New password" helperText="At least 16 characters."
     autoComplete="new-password" value={password} minLength={16} maxLength={1024} required
     invalid={Boolean(passwordError)||(password!==''&&password.length<16)} invalidText={passwordError||'Use at least 16 characters.'}
     onChange={event=>{setPassword(event.target.value);setPasswordError('');}}/>
     <PasswordInput id="reset-confirm" labelText="Confirm new password" autoComplete="new-password"
      value={confirmation} maxLength={1024} invalid={mismatch} invalidText="Passwords do not match."
      onChange={event=>setConfirmation(event.target.value)} required/></>:
     <p>Confirm that this email address can be used to recover the account.</p>}
    <Button size="md" type="submit" disabled={isReset&&(password.length<16||password!==confirmation)}>
     {isInvite?'Set password':isReset?'Change password':'Verify recovery email'}
    </Button>
   </Stack></form>:
   <Message>{link.purpose==='invalid'?'This recovery link is invalid.':
    !available?'Password recovery is not available right now.':'This recovery link is invalid.'}</Message>}
  <Button kind="ghost" size="md" onClick={()=>onBack(isReset&&status==='complete')}><BackLabel>{authenticated&&!(isReset&&status==='complete')?'Back to workspace':'Back to sign in'}</BackLabel></Button>
 </RecoveryPanel>;
}

export function EnrollRecovery({onClose,canEnroll,available,checking,emailHint,emailVerified}) {
 const form=useRef(null);
 const [email,setEmail]=useState(emailHint||''),[password,setPassword]=useState(''),[status,setStatus]=useState('idle');
 async function submit(event) {
  event.preventDefault();
  if(!canEnroll||status==='busy'||email.trim().length<3||password.length<16)return;
  setStatus('busy');
  try{
   const result=await api(recoveryPath+'/enroll',{method:'POST',json:{email:email.trim(),current_password:password}});
   if(result?.accepted!==true)throw new Error('Request not accepted');
   setEmail('');setStatus('accepted');
  }catch{setStatus('error');}
  finally{setPassword('');}
 }
 if(!canEnroll)return <Modal open passiveModal size="sm" modalHeading="Recovery email" onRequestClose={onClose}>
  {checking?<p role="status">Checking password recovery…</p>:<Message kind="info">{available?'This local account is not eligible for email recovery. Contact your administrator.':'Password recovery is not available. Check SMTP configuration and the recovery service.'}</Message>}
 </Modal>;
 if(status==='accepted')return <Modal open passiveModal size="sm" modalHeading="Recovery email" onRequestClose={onClose}>
  <p>Check your email for a verification link. You can open it on any device. Your recovery address will not change until you verify it.</p>
 </Modal>;
 return <Modal open size="sm" modalHeading="Recovery email" primaryButtonText="Send link"
  secondaryButtonText="Cancel" primaryButtonDisabled={status==='busy'||email.trim().length<3||password.length<16}
  onRequestClose={onClose} onRequestSubmit={()=>form.current?.requestSubmit()}>
  <form ref={form} onSubmit={submit}><Stack gap={5}>
   <p>{emailVerified?'Your current recovery address is verified. Enter a new address to change it.':'Add or change the address used to recover this local account. Verify the new address before it can be used.'}</p>
   {status==='error'&&<Message>The verification request could not be submitted. Check your password and try again.</Message>}
   <TextInput id="recovery-email" type="email" labelText="Recovery email address" autoComplete="email" autoFocus required
    maxLength={254} value={email} onChange={event=>setEmail(event.target.value)}/>
   <PasswordInput id="recovery-current" labelText="Current password" autoComplete="current-password" required
    minLength={16} maxLength={1024} value={password} onChange={event=>setPassword(event.target.value)}/>
  </Stack></form>
 </Modal>;
}

// External contact links are independent of sign-in and local account recovery.
// Strip the bearer token synchronously before any app or session data is loaded.
export function readContactNotificationLink() {
 const parts=location.hash.split('/');
 if(parts[0]!=='#'||!['contact-notifications','advisory-recipients'].includes(parts[1]))return null;
 const recipient=parts[1]==='advisory-recipients';
 history.replaceState(null,'',location.pathname+location.search);
 const [, ,purpose,token]=parts;
 return parts.length===4&&['verify','unsubscribe'].includes(purpose)&&tokenShape.test(token)
  ?{purpose,token,...(recipient?{recipient:true}:{})}:{purpose:'invalid',...(recipient?{recipient:true}:{})};
}

// New personal subscriptions share the anonymous entry guard but use a
// separate endpoint and token purpose. Never mount the signed-in workspace.
export function readAdvisorySubscriptionLink() {
 const parts=location.hash.split('/');
 if(parts[0]!=='#'||parts[1]!=='advisory-subscription')return null;
 history.replaceState(null,'',location.pathname+location.search);
 const [, ,purpose,token]=parts;
 return parts.length===4&&purpose==='unsubscribe'&&tokenShape.test(token)
  ?{purpose,token,personal:true}:{purpose:'invalid',personal:true};
}

export function ContactNotificationLink({link,onForgetToken,brand}) {
 const [status,setStatus]=useState('idle');
 const pending=useRef(false);
 const personal=link.personal===true,recipient=link.recipient===true;
 const verifying=!personal&&link.purpose==='verify',unsubscribing=link.purpose==='unsubscribe';
 const canSubmit=Boolean(link.token&&(verifying||unsubscribing));
 const title=verifying?'Confirm vulnerability notifications':unsubscribing?(personal?'Unsubscribe from advisory notifications':'Unsubscribe from vulnerability notifications'):'Notification link';
 async function submit(event) {
  event.preventDefault();
  if(pending.current||!canSubmit)return;
  pending.current=true;setStatus('busy');
  try {
   const result=await fetch(personal?'/api/public/advisory-subscription/unsubscribe':recipient?'/api/public/advisory-recipients/'+link.purpose:'/api/public/notification-contacts/'+link.purpose,{
    method:'POST',credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({token:link.token}),
   });
   if(result.status!==204)throw new Error('Rejected');
   onForgetToken();setStatus('complete');
  }catch{onForgetToken();setStatus('error');}
  finally{pending.current=false;}
 }
 return <RecoveryPanel title={title} brand={brand}>
  {status==='complete'?<Message kind="success">{verifying?(recipient?'Your advisory notification subscription is confirmed. You can unsubscribe from any notification.':'Your consent to receive vulnerability notifications is confirmed. Your administrator can now enable notifications.'):personal?'You are unsubscribed from personal advisory notifications.':'You are unsubscribed from vulnerability notifications.'}</Message>:
   status==='error'?<Message>This notification link could not be used. Contact your administrator.</Message>:
   status==='busy'?<p role="status">Submitting…</p>:
   canSubmit?<form onSubmit={submit}><Stack gap={5}>
    <p>{verifying?(recipient?'Confirm the advisory notification subscription described in your invitation email. You can unsubscribe at any time. This does not create a Beacon account or give access to Beacon.':'Confirm that you agree to receive vulnerability notification emails for the customer your administrator has registered you with. You can unsubscribe at any time using the link in each message. This does not create a Beacon account or give access to Beacon.'):personal?'Confirm that you want to stop receiving your personal advisory notification emails. Other customer notification preferences and your Beacon account are not changed.':'Confirm that you want to stop receiving vulnerability notification emails. This does not change any Beacon account.'}</p>
    <Button size="md" type="submit">{verifying?'Confirm notifications':'Unsubscribe'}</Button>
   </Stack></form>:<Message>This notification link is invalid.</Message>}
  {(status==='complete'||status==='error'||!canSubmit)&&<p>You can close this tab.</p>}
 </RecoveryPanel>;
}
