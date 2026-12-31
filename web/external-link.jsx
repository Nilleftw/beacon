import React,{useId} from 'react';
import {Button,Link} from '@carbon/react';
import {Launch} from '@carbon/react/icons';

// Carbon Link / Launch: https://www.carbondesignsystem.com/building-blocks/core/components/link/guidelines
export function ExternalLink({href,children,label,inline=false}){
 const descriptionId=useId();
 const description=<span id={descriptionId} className="cds--visually-hidden">Opens in a new tab</span>;
 if(!children)return <><Button href={href} target="_blank" rel="noopener noreferrer"
  kind="ghost" size="sm" renderIcon={Launch} hasIconOnly autoAlign iconDescription={label}
  aria-describedby={descriptionId}/>{description}</>;
 return <><Link className="beacon-external-link" inline={inline} href={href} target="_blank" rel="noopener noreferrer" aria-label={label}
  aria-describedby={descriptionId}>{children}{!inline&&<Launch size={16} aria-hidden="true"/>}</Link>{description}</>;
}
