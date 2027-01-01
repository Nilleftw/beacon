import {expect} from '@playwright/test';

export async function chooseFormOption(page,label,option){
 const control=page.getByRole('combobox',{name:label,exact:true});
 if(await control.inputValue()===option&&await control.getAttribute('aria-expanded')==='false')return;
 await expect(control).toBeEnabled();
 await control.click();
 await control.fill(option);
 await expect(control).toHaveAttribute('aria-expanded','true');
 await page.getByRole('option',{name:option,exact:true}).click();
 await expect(control).toHaveValue(option);
}

export async function chooseDeviceProduct(page,vendor,product){
 await page.locator('#new-device-vendor').click();
 await page.getByRole('option',{name:vendor,exact:true}).click();
 await chooseFormOption(page,'Software family',product);
}

export const chooseDeviceSite=(page,site='Synthetic site')=>chooseFormOption(page,'Site',site);

// A selected ComboBox value can be visible before Carbon settles its focus
// and enables the form submit. Wait for the committed interaction state.
export async function submitDeviceForm(page,firmware,label,keyboard){
 await expect(firmware).toHaveAttribute('aria-expanded','false');
 const action=page.getByRole('button',{name:label,exact:true});
 await expect(action).toBeEnabled();
 if(keyboard){
  await action.focus();
  await expect(action).toBeFocused();
  await page.keyboard.press('Enter');
 }else await action.click();
}
