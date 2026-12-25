import React,{forwardRef} from 'react';
import {HeaderPanel} from '@carbon/react';

// Carbon's panel remains the interactive container. The three global panels
// share the same visual shell and heading; the Team listbox uses matching styles.
export const HeaderDisclosurePanel=forwardRef(function HeaderDisclosurePanel(
 {label,heading=label,className='',children,...props},ref,
){
 return <HeaderPanel ref={ref} {...props} className={'workspace-header-panel '+className}
  aria-label={label} role="region" tabIndex={-1} expanded addFocusListeners={false}>
  <div className="workspace-header-panel-title"><span title={heading}>{heading}</span></div>
  {children}
 </HeaderPanel>;
});
