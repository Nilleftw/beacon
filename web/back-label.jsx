import React from 'react';
import {ChevronLeft} from '@carbon/react/icons';

export function BackLabel({children}){
 return <span className="back-label"><ChevronLeft size={16} aria-hidden="true"/><span>{children}</span></span>;
}
