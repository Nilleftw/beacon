import React from 'react';
import {Stack} from '@carbon/react';
import {ExternalLink} from './external-link.jsx';

// Both the grouped work queue and individual findings use the verified values
// returned by the matcher; never infer a fix from a CVE title or OS version.
export function hasWindowsFix(kb,build){
 return /^KB[0-9]{7}$/.test(kb??'')&&/^[0-9]+\.[0-9]+$/.test(build??'');
}
export function WindowsFix({kb,build,label=false,kind="os"}){
 if(!hasWindowsFix(kb,build))return <span>No verified update</span>;
 return <Stack gap={2}>
  <span className="windows-fix-reference">{label&&<strong>{kind==="winre"?"WinRE fix: ":"Fix: "}</strong>}<ExternalLink href={'https://support.microsoft.com/help/'+kb.slice(2)}>{kb}</ExternalLink></span>
  <small>{kind==="winre"?"Fixed WinRE build":"Fixed build"} {build}</small>
 </Stack>;
}
export function windowsPatchStep({affected,review,hasFix,pending,kind="os"}){
 if(!hasFix)return pending&&!affected&&!review?'Wait for reassessment.':'Verify the installed build and Microsoft guidance before selecting an update.';
 if(kind==="winre")return "Check the installed Windows Recovery Environment (WinRE) version separately. Apply the listed WinRE update or a later applicable WinRE update if required. The OS build does not verify this fix.";
 const patch='Install the listed update or a later applicable cumulative security update. Record the installed build in Beacon.';
 if(affected&&review)return patch+' For Needs review, also verify whether the affected component or role is installed.';
 if(review)return 'Verify whether the affected component or role is installed. If affected, '+patch[0].toLowerCase()+patch.slice(1);
 return patch;
}
