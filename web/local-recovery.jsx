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
 return parts.length===4&&['reset','verify'].includes(purpose)&&tokenShape.test(token)
  ?{purpose,token}:{purpose:'invalid'};
}

function Message({children,kind='error'}) {
 return <InlineNotification lowContrast hideCloseButton kind={kind} title={children}/>;
}
function RecoveryPanel({title,children}) {
 const heading=useRef(null);
 useEffect(()=>{heading.current?.focus({preventScroll:true});},[title]);
 return <div className="sign-in-page"><section className="sign-in-panel" aria-labelledby="recovery-heading">
  <Stack gap={5}><h1 id="recovery-heading" ref={heading} tabIndex={-1}>{title}</h1>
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
 const [password,setPassword]=useState(''),[confirmation,setConfirmation]=useState(''),[status,setStatus]=useState('idle'),[reuse,setReuse]=useState(false);
 const isReset=link.purpose==='reset',isVerify=link.purpose==='verify';
 const canSubmit=Boolean(link.token&&available&&(isReset||isVerify));
 const mismatch=confirmation!==''&&password!==confirmation;
 async function submit(event) {
  event.preventDefault();
  if(status==='busy'||!canSubmit||(isReset&&(password.length<16||password!==confirmation)))return;
  setStatus('busy');
  const json=isReset?{token:link.token,new_password:password}:{token:link.token};
  setPassword('');setConfirmation('');setReuse(false);
  try{
   const result=await api(recoveryPath+(isReset?'/redeem':'/confirm'),{method:'POST',json,csrf:false});
   if(result!==null)throw new Error('Unexpected recovery response');
   onForgetToken();setStatus('complete');
  }catch(error){
   if(isReset&&error.code==='PASSWORD_REUSE'){
    setReuse(true);setStatus('idle');requestAnimationFrame(()=>document.getElementById('reset-new')?.focus());
   }else{onForgetToken();setStatus('error');}
  }
 }
 return <RecoveryPanel title={isReset?'Set a new password':isVerify?'Verify recovery email':'Recovery link'}>
  {status==='complete'?<Message kind="success">{isReset?'Password changed. Sign in with your new password.':'Your recovery email is verified.'}</Message>:
   status==='error'?<Message>{isReset?'This reset link could not be used. Request a new link.':'This verification link could not be used. Start again from Account.'}</Message>:
   status==='busy'?<p role="status">Submitting…</p>:
   canSubmit?<form onSubmit={submit}><Stack gap={5}>
    {isReset?<><PasswordInput id="reset-new" labelText="New password" helperText="At least 16 characters."
     autoComplete="new-password" value={password} minLength={16} maxLength={1024} required
     invalid={reuse||(password!==''&&password.length<16)} invalidText={reuse?'Choose a different password from your current or initial password.':'Use at least 16 characters.'}
     onChange={event=>{setPassword(event.target.value);setReuse(false);}}/>
     <PasswordInput id="reset-confirm" labelText="Confirm new password" autoComplete="new-password"
      value={confirmation} maxLength={1024} invalid={mismatch} invalidText="Passwords do not match."
      onChange={event=>setConfirmation(event.target.value)} required/></>:
     <p>Confirm that this email address can be used to recover the account.</p>}
    <Button size="md" type="submit" disabled={isReset&&(password.length<16||password!==confirmation)}>
     {isReset?'Change password':'Verify recovery email'}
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
