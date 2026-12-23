import React, {useState} from 'react';
import {InlineNotification, Link, Select, SelectItem, Stack} from '@carbon/react';

const languageKey='fortiwatch-help-language-v1';
const guideLabels={
 sv:{title:'Snabbguide för tekniker',description:'Från ett säkerhetsmeddelande till rätt åtgärd för en enhet. Exemplet nedan är fiktivt.',back:"Tillbaka till Overview",language:'Språk'},
 en:{title:'Quick guide for technicians',description:'From a security advisory to the right action for a device. The example below is fictional.',back:'Back to Overview',language:'Language'},
};

function savedLanguage(){
 try{return localStorage.getItem(languageKey)==='sv'?'sv':'en';}
 catch{return 'en';}
}

export function QuickStart({Page}) {
 const [language,setLanguage]=useState(savedLanguage);
 const labels=guideLabels[language];
 function changeLanguage(event){
  const next=event.target.value;
  if(next!=='sv'&&next!=='en')return;
  setLanguage(next);
  try{localStorage.setItem(languageKey,next);}catch{/* Browser storage can be disabled. */}
 }
 return <article lang={language}>
  <Page title={labels.title} contentColumns={{sm:4,md:6,lg:8}} returnLink={['#/','Overview',labels.back]}
   description={labels.description} actions={<Select id="help-language" labelText={labels.language} value={language}
    onChange={changeLanguage} size="sm">
    <SelectItem value="sv" text="Svenska" lang="sv"/>
    <SelectItem value="en" text="English" lang="en"/>
   </Select>}>
   {language==='sv'?<SwedishGuide/>:<EnglishGuide/>}
  </Page>
 </article>;
}

function SwedishGuide(){
 return <Stack gap={6}>
      <section aria-labelledby="help-find">
       <h2 id="help-find">1. Hitta det som behöver göras</h2>
       <Stack gap={3}>
        <p>Öppna <Link lang="en" href="#/">Overview</Link> och börja i <strong lang="en">Priority advisories</strong>. Har du redan ett CVE-ID? Sök i <Link lang="en" href="#/advisories">Advisories</Link>. Välj <strong lang="en">All</strong> om du vill söka i hela listan. <strong lang="en">Work remaining</strong> är förvalt och visar pågående arbete. <strong lang="en">Completed</strong> visar ärenden där allt arbete är klart. Kontrollera vilket team som är valt om listan inte innehåller det du väntar dig.</p>
        <p><strong lang="en">Work remaining</strong> är summan av <strong lang="en">Unresolved</strong> och <strong lang="en">Needs review</strong>. Under <strong lang="en">Devices</strong> kan du växla mellan <strong lang="en">All devices</strong>, <strong lang="en">Work remaining</strong> och <strong lang="en">Completed</strong>. Klart betyder att arbetet är hanterat, inte alltid att enheten är patchad.</p>
        <p>Välj <strong lang="en">My work</strong> i <strong lang="en">Overview</strong> för att se dina öppna tilldelningar. <strong lang="en">Last change</strong> visar senaste registrerade status- eller tilldelningsändring, inte automatiska bedömningar. I enhetsradens trepunktsmeny väljer du <strong lang="en">Assign</strong> och sedan <strong lang="en">Assign to me</strong>, eller väljer en kollega och bekräftar med <strong lang="en">Assign</strong>. Om arbetet redan är tilldelat, välj <strong lang="en">Change assignee</strong>, välj vem som tar över och bekräfta med <strong lang="en">Reassign</strong>.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-assess">
       <h2 id="help-assess">2. Läs bedömningen för enheten</h2>
       <Stack gap={3}>
        <p>Öppna säkerhetsmeddelandet. Under <strong lang="en">Vulnerability summary</strong> finns typ, autentisering och påverkan. Välj <strong lang="en">Details</strong> för att läsa uppgifterna i Beacon eller <strong lang="en">Vendor advisory</strong> för att öppna leverantörens original, när länken finns. Fäll ut enhetens rad under <strong lang="en">Devices</strong>. Läs <strong lang="en">Next step</strong> och <strong lang="en">Assessment evidence</strong>. Kontrollera modell, installerad firmware och de villkor som leverantören anger.</p>
        <p><strong lang="en">Affected</strong> betyder att bedömningen pekar ut enheten som påverkad. Det betyder inte att den faktiska exponeringen har verifierats. <strong lang="en">First fixed</strong> visas när en fixversion kan anges; kontrollera att den passar enheten. Om kompatibiliteten är oklar, kontrollera leverantörens råd innan du väljer åtgärd. Firmware- och livscykeluppgifter finns under <strong lang="en">Firmware and support</strong> när det finns underlag.</p>
        <p>Om modellen saknas eller är fel, öppna radens trepunktsmeny och välj <strong lang="en">Change model</strong> om alternativet visas. Ange den verifierade modellen och välj <strong lang="en">Save model</strong>. Beacon uppdaterar inventariet och köar en ny bedömning. Du behöver inte tilldela dig arbetet först.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-finish">
       <h2 id="help-finish">3. Gör åtgärden och kom i mål</h2>
       <Stack gap={4}>
        <Stack gap={2}>
         <h3>Patchat → Fixed</h3>
         <p>Exempel: Labbrandväggen <strong lang="en">edge-lab-01</strong> visas som <strong lang="en">Unresolved</strong>. Du installerar och bekräftar en kompatibel fixversion på enheten. Öppna radens trepunktsmeny och välj <strong lang="en">Change firmware</strong>. Välj versionen som faktiskt körs och klicka på <strong lang="en">Save firmware</strong>.</p>
         <p>Beacon köar en ny bedömning. När underlaget bekräftar att den registrerade versionen innehåller fixen visas <strong lang="en">Fixed</strong> automatiskt. Du behöver inte också välja <strong lang="en">Resolved</strong>.</p>
        </Stack>
        <Stack gap={2}>
         <h3>Åtgärdat på annat sätt → Resolved</h3>
         <p>Om du har genomfört och kontrollerat en annan åtgärd, till exempel en av leverantörens godkända workarounds, välj <strong lang="en">Resolved</strong> i cellen <strong lang="en">Status</strong>. Skriv vad du gjorde och hur du kontrollerade det i <strong lang="en">Reason</strong>. Lägg till ärendenummer om det finns och välj <strong lang="en">Save status</strong>.</p>
        </Stack>
        <Stack gap={2}>
         <h3>Villkoren gäller inte → Not applicable</h3>
         <p>Om du kan visa att leverantörens villkor inte gäller enheten, välj <strong lang="en">Not applicable</strong> när det finns som val. Skriv vilket villkor det gäller och vad du kontrollerade. Det är inte samma sak som en installerad patch.</p>
        </Stack>
        <Stack gap={2}>
         <h3>Underlag saknas → utred vidare</h3>
         <p><strong lang="en">Needs review</strong> betyder att något behöver kontrolleras innan ärendet kan stängas. Kontrollera det som saknas, till exempel firmware, modell eller konfiguration. Vänta på ny bedömning om det står <strong lang="en">Reassessment pending</strong>. Använd <strong lang="en">Investigating</strong> eller <strong lang="en">Planned</strong> när det passar; de avslutar inte arbetet.</p>
        </Stack>
        <InlineNotification kind="info" lowContrast hideCloseButton title="Beacon uppgraderar inte enheten."
         subtitle="Spara den version som faktiskt körs. Tidigare manuella beslut och kommentarer finns under View work history i radens trepunktsmeny."/>
       </Stack>
      </section>
      <section aria-labelledby="help-batch">
       <h2 id="help-batch">4. Ändra status eller ansvarig för flera enheter</h2>
       <Stack gap={3}>
        <p>Under <strong lang="en">Devices</strong>, välj <strong lang="en">Select devices</strong> i tabellens verktygsrad. Är valet inte tillgängligt kan du sakna behörighet att ändra status eller tilldelning.</p>
        <p>Markera enheter, även från olika kunder, och välj <strong lang="en">Change status</strong>. Välj en status som gäller för alla markerade enheter och skriv varför. Kontrollera listan innan du sparar.</p>
        <p>Välj <strong lang="en">Change assignee</strong> för att tilldela upp till 25 enheter, även från olika kunder. Välj en tillgänglig kollega eller <strong lang="en">Assign to me</strong> och spara med <strong lang="en">Assign</strong>. Med Microsoft-inloggning kan du tilldela dig själv; andra Microsoft-konton kan saknas i listan. Välj <strong lang="en">Done selecting devices</strong> när du vill lämna urvalsläget.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-account">
       <h2 id="help-account">5. Inloggning och lösenord</h2>
       <Stack gap={3}>
        <p>Om din installation erbjuder Microsoft-inloggning kan du välja <strong lang="en">Sign in with Microsoft</strong>. Ändra och återställ i så fall lösenordet via organisationen. Lokala konton kan ändra sitt eget lösenord via <strong lang="en">Change password</strong> i kontomenyn.</p>
        <p>Med SMTP aktiverat kan du registrera och verifiera din adress via <strong lang="en">Recovery email</strong>. Därefter kan du använda <strong lang="en">Forgot password?</strong> på inloggningssidan. Öppna återställningslänken på valfri enhet och ange ett nytt lösenord.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-setup">
       <h2 id="help-setup">6. Lägg till inventarie och konfigurera Beacon</h2>
       <Stack gap={3}>
        <p>Skapa kunder och sajter under <Link href="#/customers" lang="en">Customers</Link>. Använd <strong lang="en">Import devices</strong> under Inventory för CSV-import. Ladda ned mallen, förhandsgranska och godkänn raderna innan du importerar. Befintliga enheter hoppas över om du inte väljer att uppdatera dem.</p>
        <p>Operator konfigurerar <Link href="#/settings" lang="en">Settings</Link>: <strong lang="en">Sources</strong> för firmwarekataloger och sårbarhetskällor, <strong lang="en">SMTP</strong> för e-post och <strong lang="en">Single sign-on</strong> för Microsoft Entra ID. Spara SSO-utkastet, testa och aktivera det. Tilldela användarna approller i Entra. Lokal inloggning finns kvar.</p>
        <p>Kontrollera synkroniseringar och bedömningsjobb i <strong lang="en">System status</strong>. En tom lista är inte bevis på att enheterna är säkra.</p>
       </Stack>
      </section>
     </Stack>;
}

function EnglishGuide(){
 return <Stack gap={6}>
      <section aria-labelledby="help-find">
       <h2 id="help-find">1. Find what needs attention</h2>
       <Stack gap={3}>
        <p>Open <Link href="#/">Overview</Link> and start with <strong>Priority advisories</strong>. Already have a CVE ID? Search in <Link href="#/advisories">Advisories</Link>. Choose <strong>All</strong> to search the full list. <strong>Work remaining</strong> is the default and shows open work. <strong>Completed</strong> shows advisories with work recorded and none remaining. Check which team is selected if you cannot find what you expect.</p>
        <p><strong>Work remaining</strong> combines <strong>Unresolved</strong> and <strong>Needs review</strong>. Under <strong>Devices</strong>, switch between <strong>All devices</strong>, <strong>Work remaining</strong> and <strong>Completed</strong>. Completed means the work has been handled, not necessarily patched.</p>
        <p>Choose <strong>My work</strong> in <strong>Overview</strong> to see your open assignments. <strong>Last change</strong> shows the latest recorded status or assignment change, not automated assessments. In the device row’s actions menu, choose <strong>Assign</strong> and then <strong>Assign to me</strong>, or choose a colleague and confirm with <strong>Assign</strong>. If the work is already assigned, select <strong>Change assignee</strong>, choose the new assignee and confirm with <strong>Reassign</strong>.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-assess">
       <h2 id="help-assess">2. Review the device assessment</h2>
       <Stack gap={3}>
        <p>Open the advisory. <strong>Vulnerability summary</strong> shows the type, authentication and impact. Choose <strong>Details</strong> to read the evidence in Beacon, or <strong>Vendor advisory</strong> to open the original when a link is available. Under <strong>Devices</strong>, expand the row and read <strong>Next step</strong> and <strong>Assessment evidence</strong>. Check the model, installed firmware and any conditions the vendor specifies.</p>
        <p><strong>Affected</strong> means the assessment identifies the device as affected. It does not mean actual exposure has been verified. <strong>First fixed</strong> appears when a fixed release can be identified. Check that the release is compatible with the device. If compatibility is unclear, check the vendor guidance before deciding what to do. Firmware and lifecycle details appear under <strong>Firmware and support</strong> when evidence is available.</p>
        <p>If the model is missing or incorrect, open the row’s actions menu and choose <strong>Change model</strong> if available. Enter the verified model and select <strong>Save model</strong>. Beacon updates inventory and queues a reassessment. You do not need to assign the work to yourself first.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-finish">
       <h2 id="help-finish">3. Take action and close the finding</h2>
       <Stack gap={4}>
        <Stack gap={2}>
         <h3>Patched → Fixed</h3>
         <p>Example: The lab firewall <strong>edge-lab-01</strong> is listed as <strong>Unresolved</strong>. Install and verify a compatible fixed release on the device. Open the row’s actions menu and choose <strong>Change firmware</strong>. Select the version actually running and choose <strong>Save firmware</strong>.</p>
         <p>Beacon queues a reassessment. If the evidence confirms that the recorded version includes the fix, Beacon shows <strong>Fixed</strong> automatically. You do not need to select <strong>Resolved</strong> as well.</p>
        </Stack>
        <Stack gap={2}>
         <h3>Addressed another way → Resolved</h3>
         <p>If you applied and verified another measure, such as a vendor-approved workaround, select <strong>Resolved</strong> in the <strong>Status</strong> cell. Record what you did and how you verified it in <strong>Reason</strong>. Add a ticket reference if available and select <strong>Save status</strong>.</p>
        </Stack>
        <Stack gap={2}>
         <h3>Conditions do not apply → Not applicable</h3>
         <p>If you can verify that the vendor’s conditions do not apply to the device, select <strong>Not applicable</strong> when available. Record which condition does not apply and what you checked. This is not the same as installing a patch.</p>
        </Stack>
        <Stack gap={2}>
         <h3>Missing evidence → Investigate further</h3>
         <p><strong>Needs review</strong> means something must be checked before the finding can be closed. Verify the missing information, such as firmware, model or configuration. If you see <strong>Reassessment pending</strong>, wait for the new assessment. Use <strong>Investigating</strong> or <strong>Planned</strong> when appropriate; neither closes the finding.</p>
        </Stack>
        <InlineNotification kind="info" lowContrast hideCloseButton title="Beacon does not upgrade the device."
         subtitle="Record the version actually running on the device. Earlier manual decisions and comments are available under View work history in the row menu."/>
       </Stack>
      </section>
      <section aria-labelledby="help-batch">
       <h2 id="help-batch">4. Change status or assignee for several devices</h2>
       <Stack gap={3}>
        <p>Under <strong>Devices</strong>, choose <strong>Select devices</strong> in the table toolbar. If this option is unavailable, you may not have permission to change status or assignments.</p>
        <p>Select devices, including across customers, and choose <strong>Change status</strong>. Choose a status that applies to all selected devices and enter a reason. Check the list before saving.</p>
        <p>Choose <strong>Change assignee</strong> to assign up to 25 devices, including across customers. Choose an eligible colleague or <strong>Assign to me</strong>, then select <strong>Assign</strong>. With Microsoft sign-in you can assign devices to yourself; other Microsoft accounts may be missing from the list. Choose <strong>Done selecting devices</strong> to exit selection mode.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-account">
       <h2 id="help-account">5. Sign-in and passwords</h2>
       <Stack gap={3}>
        <p>If your installation offers Microsoft sign-in, choose <strong>Sign in with Microsoft</strong>. Change or recover that account’s password through your organisation. Local accounts can change their own password using <strong>Change password</strong> in the account menu.</p>
        <p>With SMTP enabled, register and verify your address using <strong>Recovery email</strong>. Then use <strong>Forgot password?</strong> on the sign-in page. Open the reset link on any device and choose a new password.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-setup">
       <h2 id="help-setup">6. Add inventory and configure Beacon</h2>
       <Stack gap={3}>
        <p>Create customers and sites under <Link href="#/customers">Customers</Link>. For CSV imports, use <strong>Import devices</strong> under Inventory. Download the template, preview and approve the rows before importing. Existing devices are skipped unless you choose to update them.</p>
        <p>Operators configure <Link href="#/settings">Settings</Link>: <strong>Sources</strong> for firmware catalogs and vulnerability sources, <strong>SMTP</strong> for email and <strong>Single sign-on</strong> for Microsoft Entra ID. Save the SSO draft, test it and enable it. Assign users to app roles in Entra. Local sign-in remains available.</p>
        <p>Check source sync and assessment jobs in <strong>System status</strong>. An empty list does not prove that devices are safe.</p>
       </Stack>
      </section>
     </Stack>;
}
