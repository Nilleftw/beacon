import React from 'react';
import {CheckmarkFilled} from '@carbon/react/icons';

// Carbon IconIndicator's native succeeded glyph and semantic fill. Here it is
// decorative alongside a complete text label (also inside Dropdown's label).
export function CompletionIcon(){
 return <CheckmarkFilled size={16} focusable="false" aria-hidden="true"
  className="cds--icon-indicator--succeeded advisory-completion-icon"/>;
}
export function CompletedStatusLabel({children}){
 return <span className="advisory-completed-label"><CompletionIcon/><span>{children}</span></span>;
}
