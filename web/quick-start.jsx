import {servers} from './work-area.mjs';
import {SectionNavigation} from './settings-navigation.jsx';
import React, {useEffect,useState} from 'react';
import {Button, InlineLoading, InlineNotification, Link, Select, SelectItem, Stack} from '@carbon/react';
import {api} from './live-api.mjs';
import {SupportCopy} from './support-copy.jsx';

const languageKey='beacon-help-language-v1';
const guideLabels={
 sv:{title:'Hjälp',back:"Tillbaka till Overview",language:'Språk'},
 en:{title:'Help',back:'Back to Overview',language:'Language'},
};

function savedLanguage(){
 try{return localStorage.getItem(languageKey)==='sv'?'sv':'en';}
 catch{return 'en';}
}

function NotificationHelp(){
 return <p>Open <strong>Settings → Notifications → My notifications</strong> for new confirmed matches. Local users verify a recovery email, select customers and vendors and opt in. All nine supported vendors are available; new vendors are not added to saved selections automatically. Operators manage email recipients without Beacon accounts under Settings → Notifications → Recipients; recipients must confirm before receiving recurring mail. Previously configured customer rules can be reviewed by Operators in <Link href="#/settings/notifications/legacy-internal">legacy internal settings</Link>. Microsoft account subscriptions require the separate Graph authorization worker, configured and tested by an Operator under Single sign-on settings. Check access and verify your mailbox before opting in.</p>;
}

export function QuickStart({Page,section,useLoad}) {
 const [language,setLanguage]=useState(savedLanguage);
 const labels=guideLabels[language];
 const routes=['general','network','servers','about'];
 const selected=routes.includes(section)?routes.indexOf(section):(servers?2:1);
 const aboutSelected=routes[selected]==='about';
 const names=[language==='sv'?'Allmänt':'General','Network & Security','Servers',language==='sv'?'Om':'About'];
 const panels=[<Stack gap={6}>
  <h2>{language==='sv'?'Gemensam hjälp':'General help'}</h2>
  <GeneralGuide language={language}/>
 </Stack>,<Stack gap={6}>
  <h2>{language==='sv'?'Snabbguide för nätverk och säkerhet':'Network & Security quick guide'}</h2>
  <p>{language==='sv'?'Från säkerhetsmeddelande till åtgärd för en enhet. Exemplet är fiktivt.':'From a security advisory to remediation for a network device. The example is fictional.'}</p>
  {language==='sv'?<SwedishGuide/>:<EnglishGuide/>}
 </Stack>,<ServerGuide language={language}/>,<AboutPanel language={language} useLoad={useLoad}/>];
 function changeLanguage(event){
  const next=event.target.value;
  if(next!=='sv'&&next!=='en')return;
  setLanguage(next);
  try{localStorage.setItem(languageKey,next);}catch{/* Browser storage can be disabled. */}
 }

 return <article lang={language}>
  <Page title={aboutSelected?(language==='sv'?'Om Beacon':'About Beacon'):labels.title} contentColumns={{sm:4,md:6,lg:8}}
   returnLink={aboutSelected?['#/help','Help',language==='sv'?'Tillbaka till Hjälp':'Back to Help']:['#/','Overview',labels.back]}
   actions={<Select id="help-language" labelText={labels.language} value={language}
    onChange={changeLanguage} size="sm">
    <SelectItem value="sv" text="Svenska" lang="sv"/>
    <SelectItem value="en" text="English" lang="en"/>
   </Select>} beforeHeading={<SectionNavigation label={language==='sv'?'Hjälpguider':'Help guides'} items={names.map((name,index)=>[name,'#/help/'+routes[index]])} current={'#/help/'+routes[selected]}/>}>
   <section aria-label={names[selected]}>{panels[selected]}</section>
  </Page>
 </article>;
}

function AboutPanel({language,useLoad}){
 const sv=language==='sv';
 const result=useLoad(signal=>api('/api/about',{signal}),[]);
 // Move focus to About after navigation from Help or System status.
 useEffect(()=>{
  document.getElementById('main-content')?.focus({preventScroll:true});
  window.scrollTo({top:0,behavior:'instant'});
 },[]);
 const info=result.value;
 const unavailable=sv?'Inte registrerad':'Not recorded';
 const demo=info?.interactive_demo===true;
 const artifact=demo?(sv?'Demoversion':'Demo version'):(sv?'Installerad version':'Installed version');
 const build=demo?(sv?'Demons byggrevision':'Demo build revision'):(sv?'Byggrevision':'Build revision');
 const staticAsset=name=>import.meta.env.BASE_URL+name;
 return <Stack gap={6}>
  <p>{sv?'Beacon är självhostad programvara med öppen källkod för hantering av sårbarheter.':'Beacon is self-hosted, open-source software for vulnerability management.'}</p>
  <section aria-labelledby="about-version"><Stack gap={4}>
   <h2 id="about-version">Version</h2>
   {result.error?<Stack gap={3}>
    <InlineNotification kind="error" lowContrast hideCloseButton title={sv?'Kunde inte läsa versionsinformationen.':'Could not load version information.'}/>
    <div><Button kind="secondary" size="sm" onClick={result.retry}>{sv?'Försök igen':'Retry'}</Button></div>
   </Stack>:!info?<InlineLoading description={sv?'Läser versionsinformation…':'Loading version information…'}/>:<>
    {demo&&<p>{sv?'Interaktiv demo med fiktiva data. Ingen anslutning till en aktiv Beacon-installation.':'Interactive demo with fictional data. Not connected to a live Beacon installation.'}</p>}
    <dl className="record-facts">
     <div><dt>{artifact}</dt><dd>{info.running_version??unavailable}</dd></div>
    </dl>
    {(info.running_version||info.running_build_revision)&&<SupportCopy
     key={[language,info.running_version,info.running_build_revision].join(':')}
     label={sv?'Kopiera versionsinformation':'Copy version information'}
     text={artifact+': '+(info.running_version??unavailable)+'\n'+build+': '+(info.running_build_revision??unavailable)}
     copiedLabel={sv?'Kopierat':'Copied'} errorLabel={sv?'Kunde inte kopiera.':'Could not copy.'}/> }
   </>}
  </Stack></section>
  <section aria-labelledby="about-license"><Stack gap={3}>
   <h2 id="about-license">{sv?'Licens och upphovsrätt':'License and attribution'}</h2>
   <p>{sv?'Beacon distribueras under Apache License 2.0. Material från tredje part omfattas av respektive licenser.':'Beacon is distributed under the Apache License 2.0. Third-party material remains subject to its applicable licenses.'}</p>
   <ul className="help-resource-links">
    <li><Link href={staticAsset('LICENSE')} target="_blank" rel="noreferrer">Apache License 2.0</Link></li>
    <li><Link href={staticAsset('NOTICE')} target="_blank" rel="noreferrer">{sv?'Upphovsrätt och erkännanden (NOTICE)':'Copyright and attribution (NOTICE)'}</Link></li>
    <li><Link href={staticAsset('licenses/WEB-THIRD-PARTY-NOTICES.txt')} target="_blank" rel="noreferrer">{sv?'Licenser för webbgränssnittets beroenden':'Frontend third-party notices'}</Link></li>
    <li><Link href={staticAsset('licenses/IBM-Plex-OFL.txt')} target="_blank" rel="noreferrer">{sv?'IBM Plex-teckensnittets licens':'IBM Plex font license'}</Link></li>
    <li><Link href={staticAsset('licenses/icons-Apache-2.0.txt')} target="_blank" rel="noreferrer">{sv?'Ikonlicens':'Icon license'}</Link></li>
   </ul>
  </Stack></section>
  <section aria-labelledby="about-project"><Stack gap={3}>
   <h2 id="about-project">{sv?'Projektet':'Project'}</h2>
   <ProjectLinks language={language}/>
  </Stack></section>
 </Stack>;
}

function ProjectLinks({language}){
 const sv=language==='sv';
 return <ul className="help-resource-links">
   <li><Link href="https://github.com/Nilleftw/beacon" target="_blank" rel="noreferrer">{sv?'Projektets källkod':'Project repository'}</Link></li>
   <li><Link href="https://github.com/Nilleftw/beacon/blob/main/docs/DOCUMENTATION.md" target="_blank" rel="noreferrer">{sv?'Dokumentation':'Documentation'}</Link></li>
   <li><Link href="https://github.com/Nilleftw/beacon/releases" target="_blank" rel="noreferrer">{sv?'Versionsinformation':'Release notes'}</Link></li>
   <li><Link href="https://github.com/Nilleftw/beacon/blob/main/docs/OPERATIONS.md#namespace-migration-from-v011" target="_blank" rel="noreferrer">{sv?'Migrering från v0.1.1':'Migration from v0.1.1'}</Link></li>
   <li><Link href="https://github.com/Nilleftw/beacon/issues" target="_blank" rel="noreferrer">{sv?'Rapportera ett problem':'Report an issue'}</Link></li>
  </ul>;
}

function SwedishGuide(){
 return <Stack gap={6}>
      <section aria-labelledby="help-find">
       <h2 id="help-find">1. Hitta det som behöver göras</h2>
       <Stack gap={3}>
        <p>Öppna <Link lang="en" href={guideHref('network','#/')}>Overview</Link> och börja i <strong lang="en">Priority advisories</strong>. Har du redan ett CVE-ID? Sök i <Link lang="en" href={guideHref('network','#/advisories')}>Advisories</Link>. Välj <strong lang="en">All</strong> om du vill söka i hela listan. <strong lang="en">Work remaining</strong> är förvalt och visar pågående arbete. <strong lang="en">Completed</strong> visar ärenden där allt arbete är klart. Kontrollera vilket team som är valt om listan inte innehåller det du väntar dig.</p>
        <p>Under <strong lang="en">Filter advisories</strong> kan du söka efter leverantör, rådgivningens produkt och bedömd enhetsmodell. Produktfiltret använder källans uppgifter; modellfiltret använder tidigare registrerade bedömningar i valt team. Flera val i samma fält kombineras med ELLER, och olika filter med OCH. Antalen i listan avser valda modeller, medan detaljvyn fortfarande visar alla enheter i teamet. Utebliven bedömning innebär inte att en enhet är säker.</p>
        <p><strong lang="en">Work remaining</strong> är summan av <strong lang="en">Unresolved</strong> och <strong lang="en">Needs review</strong>. Under <strong lang="en">Devices</strong> kan du växla mellan <strong lang="en">Assessed devices</strong>, <strong lang="en">Work remaining</strong>, <strong lang="en">Completed</strong> och <strong lang="en">Not affected</strong>. Klart betyder att arbetet är hanterat, inte alltid att enheten är patchad.</p>

        <p>Välj <strong lang="en">My work</strong> i <strong lang="en">Overview</strong> för att se dina öppna tilldelningar. <strong lang="en">Last change</strong> visar senaste registrerade status- eller tilldelningsändring, inte automatiska bedömningar. I enhetsradens trepunktsmeny väljer du <strong lang="en">Assign</strong> och sedan <strong lang="en">Assign to me</strong>, eller väljer en kollega och bekräftar med <strong lang="en">Assign</strong>. Om arbetet redan är tilldelat, välj <strong lang="en">Change assignee</strong>, välj vem som tar över och bekräfta med <strong lang="en">Reassign</strong>.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-assess">
       <h2 id="help-assess">2. Läs bedömningen för enheten</h2>
       <Stack gap={3}>
        <p>Öppna säkerhetsmeddelandet. Välj <strong lang="en">Vendor advisory</strong> för typ, autentisering, påverkan och leverantörens åtgärdsinformation. Klicka på leverantörens advisory-ID (eller CVE-ID för Microsoft) för att öppna originalet, när länken finns. Fäll ut enhetens rad under <strong lang="en">Devices</strong>. Läs <strong lang="en">Next step</strong> och <strong lang="en">Assessment evidence</strong>. Kontrollera modell, installerad firmware och de villkor som leverantören anger.</p>
        <p><strong lang="en">Affected</strong> betyder att bedömningen pekar ut enheten som påverkad. Det betyder inte att den faktiska exponeringen har verifierats. <strong lang="en">First fixed</strong> visas när en fixversion kan anges; kontrollera att den passar enheten. Om kompatibiliteten är oklar, kontrollera leverantörens råd innan du väljer åtgärd. Firmwareunderlag och upphörd support visas under <strong lang="en">Firmware and support</strong>.</p>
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
        <p>Markera de enheter du behöver, även från olika kunder, och välj <strong lang="en">Change status</strong>. Välj en status som gäller för alla markerade enheter och skriv varför. Kontrollera listan innan du sparar.</p>
        <p>Välj <strong lang="en">Change assignee</strong> för att tilldela högst 25 markerade enheter, även från olika kunder. Välj en tillgänglig kollega eller <strong lang="en">Assign to me</strong> och spara med <strong lang="en">Assign</strong>. Med Microsoft-inloggning kan du tilldela dig själv; andra Microsoft-konton kan saknas i listan. Välj <strong lang="en">Done selecting devices</strong> när du vill lämna urvalsläget.</p>
       </Stack>
      </section>

     </Stack>;
}

function EnglishGuide(){
 return <Stack gap={6}>
      <section aria-labelledby="help-find">
       <h2 id="help-find">1. Find what needs attention</h2>
       <Stack gap={3}>
        <p>Open <Link href={guideHref('network','#/')}>Overview</Link> and start with <strong>Priority advisories</strong>. Already have a CVE ID? Search in <Link href={guideHref('network','#/advisories')}>Advisories</Link>. Choose <strong>All</strong> to search the full list. <strong>Work remaining</strong> is the default and shows open work. <strong>Completed</strong> shows advisories with work recorded and none remaining. Check which team is selected if you cannot find what you expect.</p>
        <p>Under <strong>Filter advisories</strong>, search for vendors, advisory products and assessed device models. The product filter uses source-reported products; the model filter uses recorded assessments in the selected team. Multiple selections within one field are alternatives (OR), and different filters combine (AND). List counts reflect selected models; advisory details still show all devices in the selected team. No recorded assessment does not establish safety.</p>
        <p><strong>Work remaining</strong> combines <strong>Unresolved</strong> and <strong>Needs review</strong>. Under <strong>Devices</strong>, switch between <strong>Assessed devices</strong>, <strong>Work remaining</strong>, <strong>Completed</strong> and <strong>Not affected</strong>. Completed means the work has been handled, not necessarily patched.</p>

        <p>Choose <strong>My work</strong> in <strong>Overview</strong> to see your open assignments. <strong>Last change</strong> shows the latest recorded status or assignment change, not automated assessments. In the device row’s actions menu, choose <strong>Assign</strong> and then <strong>Assign to me</strong>, or choose a colleague and confirm with <strong>Assign</strong>. If the work is already assigned, select <strong>Change assignee</strong>, choose the new assignee and confirm with <strong>Reassign</strong>.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-assess">
       <h2 id="help-assess">2. Review the device assessment</h2>
       <Stack gap={3}>
        <p>Open the advisory. Select <strong>Vendor advisory</strong> for the type, authentication, impact and vendor remediation evidence. Select the vendor advisory ID (or CVE ID for Microsoft) to open the original when a link is available. Under <strong>Devices</strong>, expand the row and read <strong>Next step</strong> and <strong>Assessment evidence</strong>. Check the model, installed firmware and any conditions the vendor specifies.</p>
        <p><strong>Affected</strong> means the assessment identifies the device as affected. It does not mean actual exposure has been verified. <strong>First fixed</strong> appears when a fixed release can be identified. Check that the release is compatible with the device. If compatibility is unclear, check the vendor guidance before deciding what to do. Firmware evidence and expired support appear under <strong>Firmware and support</strong>.</p>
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
        <p>Select the devices you need, including across customers, and choose <strong>Change status</strong>. Choose a status that applies to all selected devices and enter a reason. Check the list before saving.</p>
        <p>Choose <strong>Change assignee</strong> to assign up to 25 selected devices, including across customers. Choose an eligible colleague or <strong>Assign to me</strong>, then select <strong>Assign</strong>. With Microsoft sign-in you can assign devices to yourself; other Microsoft accounts may be missing from the list. Choose <strong>Done selecting devices</strong> to exit selection mode.</p>
       </Stack>
      </section>

     </Stack>;
}


// A specific guide can be read from either workspace. Links go to the documented
// area rather than accidentally opening the other area's inventory or advisory list.
function guideHref(area,hash){
 if((area==='servers')===servers)return hash;
 return `${location.pathname}?area=${area}${hash}`;
}

function GeneralGuide({language}){
 return <Stack gap={6}>{language==='sv'?<>
      <section><h2>Notiser och tilldelningar</h2><Stack gap={3}>
        <p>Nya tilldelningar från kollegor visas under notisklockan tills de lästs. View all notifications visar de senaste 90 dagarnas notiser. Frivilliga e-postnotiser aktiveras och stängs av under Settings → Notifications → My notifications. Microsoft-roller för tilldelning speglar senaste verifierade inloggning eller sessionsförnyelse.</p>
<p>Välj <strong lang="en">My work</strong> i Overview för öppna tilldelningar i aktuellt arbetsområde. Tilldela arbete via radens åtgärdsmeny, eller markera flera rader för att ändra status eller ansvarig. <strong lang="en">Last change</strong> visar senaste manuella status- eller tilldelningsändring.</p>
</Stack></section>
      <section aria-labelledby="help-account">
       <h2 id="help-account">Inloggning och lösenord</h2>
       <Stack gap={3}>
        <p>Om din installation erbjuder Microsoft-inloggning kan du välja <strong lang="en">Sign in with Microsoft</strong>. Sessionen kan förnyas automatiskt vid aktivitet. Microsoft kan kräva ett engångsmedgivande eller ny inloggning. Ändra och återställ lösenordet via organisationen. Lokala konton kan ändra sitt eget lösenord via <strong lang="en">Change password</strong> i kontomenyn.</p>
        <p>Under <Link href="#/settings/security" lang="en">Security</Link> kan Operator ange inaktivitetstid och maximal sessionstid. Standard är 30 minuter respektive 8 timmar. Aktivitet förlänger endast inaktivitetstiden, inte den maximala tiden. Kortare gränser gäller befintliga sessioner; längre gränser gäller efter ny inloggning. Microsofts egna inloggnings- och behörighetsregler gäller fortfarande.</p>
        <p>Under <strong lang="en">Settings &gt; Security</strong> kan operatörer ange antal försök och spärrtid för lokala lösenord. Som standard ger fem misslyckade försök en minuts spärr. Varje nytt misslyckande fördubblar tiden upp till 15 minuter. Vänta innan du försöker igen. Efter 100 misslyckanden måste du återställa lösenordet eller kontakta administratören.</p>
        <p>Med SMTP aktiverat kan du registrera och verifiera din adress via <strong lang="en">Recovery email</strong>. Därefter kan du använda <strong lang="en">Forgot password?</strong> på inloggningssidan. Öppna återställningslänken på valfri enhet och ange ett nytt lösenord. Operator kan också bjuda in nya lokala användare via e-post så att de väljer sitt eget lösenord.</p>
        <p>Under <Link href="#/system/users" lang="en">Users &amp; roles</Link> hanterar Operator lokala konton och roller. Serverkonfigurerade konton kan inte redigeras där. Microsoft-roller hanteras i Entra ID; Microsoft-användare som har loggat in kan tilldelas ett team i Beacon. Team styr ansvar, inte behörighet. Lokala konton utan verifierad adress kan återställas av Operator med engångslösenord.</p>
        <p>Välj <strong lang="en">Advisory notifications</strong> i kontomenyn för nya bekräftade träffar. Lokala användare verifierar återställningsadressen, väljer leverantörer och aktiverar prenumerationen. Alla nio leverantörer kan väljas; nytillkomna leverantörer läggs inte till automatiskt i sparade val. Microsoft-konton kräver en separat Graph-synk som Operator konfigurerar och testar under Single sign-on. Kontrollera åtkomsten och verifiera din e-postadress innan du aktiverar prenumerationen.</p>
       </Stack>
      </section>
      <section aria-labelledby="help-setup">
       <h2 id="help-setup">Inventarie och konfiguration</h2>
       <Stack gap={3}>
        <p>Skapa kunder och sajter under <Link href="#/customers" lang="en">Customers</Link>. Använd <strong lang="en">Import CSV</strong> under Inventory för CSV-import i valt arbetsområde. Ladda ned mallen, förhandsgranska och godkänn raderna innan du importerar. Befintliga enheter hoppas över om du inte väljer att uppdatera dem.</p>
        <p>Operator konfigurerar <Link href="#/settings" lang="en">Settings</Link>: <strong lang="en">Sources</strong> för versionskataloger och sårbarhetskällor, <strong lang="en">SMTP</strong> för e-post, <strong lang="en">Notifications</strong> för kundnotiser och <strong lang="en">Single sign-on</strong> för Microsoft Entra ID. Spara SSO-utkastet, testa och aktivera det. Tilldela användarna approller i Entra. Lokal inloggning finns kvar.</p>
        <p>Under <Link href="#/settings/sources" lang="en">Sources</Link> väljer Operator vilka leverantörsmoduler som ska vara aktiva. Fortinet och Cisco är aktiva från början. Microsoft är avstängd från början. Palo Alto Networks, Juniper och Ubiquiti samt MikroTik är också avstängda och delar ett automatiskt verifierat Git-baserat CVE-arkiv när någon av dem aktiveras. HPE Aruba AOS-CX/AOS-S och Netgate pfSense CE/Plus är avstängda från början och använder tillverkarnas egna säkerhetsråd. Normala arkivuppdateringar hämtar bara ändringar; Full re-sync kan hämta hela arkivet vid behov. Välj ett, två eller tre kalenderår under Advisory history. Expandera en leverantör för att välja produkter. Valda produkter synkroniserar automatiskt advisories och tillgängliga verifierade firmware- eller programvarukataloger. Produkter utan verifierad katalog har endast advisory-stöd. Cisco IOS och IOS XE har verifierade kataloger för utvalda Catalyst-switchar; uppgraderingsvägar är inte verifierade. Paus stoppar nya synkroniseringar men behåller historik och arbete. Under <Link href="#/settings/netbox" lang="en">NetBox</Link> kan Operator granska och importera valda enheter till en befintlig kund och plats. En separat skrivtoken krävs för uttryckligen godkänd återföring av firmwarefältet till en länkad NetBox-enhet. Ingen automatisk synkronisering sker. Den tillåtna HTTPS-adressen hanteras av värdserverns administratör. Operator kan också aktivera frivilliga versionskontroller i <Link href="#/settings/maintenance/updates" lang="en">Maintenance → Updates</Link>; de är avstängda från början och installerar aldrig uppdateringar automatiskt. <Link href="https://github.com/Nilleftw/beacon/blob/main/docs/SOURCES.md" target="_blank" rel="noreferrer">Läs om produktstödet och begränsningarna.</Link></p>
        <p>Kontrollera synkroniseringar och bedömningsjobb i <Link href="#/system" lang="en">System status</Link>. En tom lista är inte bevis på att enheterna är säkra. Under <strong lang="en">Maintenance</strong> kan Operator hämta en krypterad kopia av databasen eller hela Beacon under drift. Spara lösenfrasen separat. Återställ i en ny isolerad installation.</p>
        <p>Under <Link href="#/settings/tls" lang="en">HTTPS certificate</Link> kan Operator granska certifikatet som är konfigurerat för Beacons egen HTTPS-lyssnare, inklusive namn, giltighetstid och SHA-256-fingeravtryck. Certifikatbyte hanteras på värden; en eventuell omvänd proxy har separat certifikat och förtroendekedja.</p>
        <p><strong lang="en">Reports &amp; export</strong> skapar interna rapporter, kundinformation på engelska eller svenska om påverkan och åtgärder samt intern Excel-export. Förhandsgranska och skicka en rapport eller engångsnotis till valda mottagare om SMTP är aktiverat. Inget skickas automatiskt.</p>
       </Stack>
      </section>
 </>:<>
      <section><h2>Notifications and assignments</h2><Stack gap={3}>
        <p>New assignments from colleagues appear under the notification bell until read. View all notifications to see your recent 90-day history. Optional email reminders can be enabled or disabled in Settings → Notifications → My notifications. Microsoft assignment roles reflect the last verified sign-in or renewal.</p>
<p>Use <strong>My work</strong> in Overview to see open assignments. Assign work from the row actions menu, or select multiple rows to change status or assignee. <strong>Last change</strong> shows the latest recorded status or assignment change.</p>
</Stack></section>
      <section aria-labelledby="help-account">
       <h2 id="help-account">Sign-in and passwords</h2>
       <Stack gap={3}>
        <p>If your installation offers Microsoft sign-in, choose <strong>Sign in with Microsoft</strong>. Your session can renew automatically during use. Microsoft may request one-time consent or another sign-in. Change or recover that account’s password through your organisation. Local accounts can change their own password using <strong>Change password</strong> in the account menu.</p>
        <p>In <Link href="#/settings/security">Security</Link>, Operators can set the idle timeout and maximum session duration. Defaults are 30 minutes and 8 hours. Activity renews the idle timeout only. Shorter limits apply to existing sessions; longer limits apply after a new sign-in. Microsoft sign-in and authorization policies still apply.</p>
        <p>Under <strong>Settings &gt; Security</strong>, Operators can set the failure threshold and lockout times for local passwords. By default, five failures start a one-minute wait. Each further failure doubles it up to 15 minutes. Wait before retrying. After 100 failures, reset the password or contact your administrator.</p>
        <p>With SMTP enabled, register and verify your address using <strong>Recovery email</strong>. Then use <strong>Forgot password?</strong> on the sign-in page. Open the reset link on any device and choose a new password. Operators can invite new local users by email so they choose their own password.</p>
        <p>In <Link href="#/system/users">Users &amp; roles</Link>, Operators manage local accounts and roles. Server-configured accounts cannot be edited there. Microsoft roles are managed in Entra ID; Microsoft users who have signed in can be assigned a Beacon team. Teams track responsibility, not access. Operators can reset local accounts without a verified address using a one-time password.</p>
        <NotificationHelp/>
       </Stack>
      </section>
      <section aria-labelledby="help-setup">
       <h2 id="help-setup">Inventory and configuration</h2>
       <Stack gap={3}>
        <p>Create customers and sites under <Link href="#/customers">Customers</Link>. Use <strong>Import CSV</strong> under Inventory to import records in the selected workspace. Download the template, preview and approve the rows before importing. Existing devices are skipped unless you choose to update them.</p>
        <p>Operators configure <Link href="#/settings">Settings</Link>: <strong>Sources</strong> for version catalogs and vulnerability sources, <strong>SMTP</strong> for email, <Link href="#/settings/notifications/recipients">Notifications → Recipients</Link> for customer alerts and <strong>Single sign-on</strong> for Microsoft Entra ID. Save the SSO draft, test it and enable it. Assign users to app roles in Entra. Local sign-in remains available.</p>
        <p>In <Link href="#/settings/sources">Sources</Link>, Operators select which vendor modules are active. Fortinet and Cisco are enabled by default. Microsoft is off by default. Palo Alto Networks, Juniper and Ubiquiti, together with MikroTik, are also off by default and share an automatically verified Git-based CVE archive when enabled. HPE Aruba AOS-CX/AOS-S and Netgate pfSense CE/Plus are off by default and use their official vendor advisories. Normal archive updates fetch only changes; Full re-sync can fetch the complete archive when needed. Choose one, two or three calendar years under Advisory history. Expand a vendor to choose products. Selected products synchronize advisories and available verified firmware or software release catalogs automatically. Products without a verified catalog remain advisory-only. Cisco IOS and IOS XE have verified catalogs for selected Catalyst switches; upgrade paths are not verified. Pausing stops new sync cycles but retains history and work. In <Link href="#/settings/netbox">NetBox</Link>, an Operator can review and import selected devices into an existing customer and site. A separate write token is required for explicitly approved firmware-field writeback to a linked NetBox device. No automatic synchronization occurs. The permitted HTTPS origin is managed by the host administrator. Operators can optionally check for releases in <Link href="#/settings/maintenance/updates">Maintenance → Updates</Link>; checks are off by default and never install updates automatically. <Link href="https://github.com/Nilleftw/beacon/blob/main/docs/SOURCES.md" target="_blank" rel="noreferrer">Review supported products and limitations.</Link></p>
        <p>Check source sync and assessment jobs in <Link href="#/system">System status</Link>. An empty list does not prove that devices are safe. Operators can download an encrypted database or full Beacon backup from <strong>Maintenance</strong> while Beacon runs. Keep the passphrase separately. Restore into a new isolated installation.</p>
        <p>Under <Link href="#/settings/tls">HTTPS certificate</Link>, Operators can review the certificate configured for Beacon’s native HTTPS listener, including names, validity dates and SHA-256 fingerprint. Certificate replacement is managed on the host; a reverse proxy has a separate certificate and trust chain.</p>
        <p><strong>Reports &amp; export</strong> works for all nine supported vendors and provides internal reports, customer impact and recommended actions for copying in English (default) or Swedish, and an internal Excel export. If SMTP is enabled, preview and send a report or one-time notification to selected recipients. Nothing is sent automatically.</p>
       </Stack>
      </section>
 </>}</Stack>;
}

function ServerGuide({language}){
 const sv=language==='sv';
 return <Stack gap={6}>
  <h2>{sv?'Snabbguide för Windows Server':'Windows Server quick guide'}</h2>
  <p>{sv?'Från verifierad serverinventering till en säkerhetsuppdatering och uppföljning.':'From verified server inventory to a security update and follow-up.'}</p>
  <section><h2>{sv?'1. Inventera servrar':'1. Add server inventory'}</h2><Stack gap={3}>
   <p>{sv?'Beacon stöder konventionella x64 LTSC Standard och Datacenter för Windows Server 2019, 2022 och 2025. Hotpatch, Annual Channel och ESU ingår inte.':'Beacon supports conventional x64 LTSC Standard and Datacenter for Windows Server 2019, 2022 and 2025. Hotpatch, Annual Channel and ESU are excluded.'}</p>
   <p><Link href={guideHref('servers','#/assets/import')}>Import CSV</Link>{sv?' med stabilt externt ID, produkt-ID, utgåva, fullständigt buildnummer och observationstid. Kontrollera kund och site i förhandsgranskningen.':' with a stable external ID, product ID, edition, full build and observation timestamp. Confirm the customer and site in preview.'}</p>
   <p>{sv?'Desktop / Server Core-ID är 11571 / 11572 för 2019, 11923 / 11924 för 2022 och 12436 / 12437 för 2025.':'Desktop / Server Core IDs are 11571 / 11572 for 2019, 11923 / 11924 for 2022 and 12436 / 12437 for 2025.'}</p>
  </Stack></section>
  <section><h2>{sv?'2. Hitta uppdateringar':'2. Find security updates'}</h2><Stack gap={3}>
   <p>{sv?'Under ':'In '}<Link href="#/settings/sources">Sources</Link>{sv?' kan Operator aktivera Microsoft under Vendors för automatisk synk. Oförändrade verifierade historiska utgåvor hämtas inte igen.':' an Operator can enable Microsoft under Vendors for automatic sync. Verified unchanged historical releases are not downloaded again.'}</p>
   <p>{sv?'Öppna ':'Open '}<Link href={guideHref('servers','#/server-updates')}>Server updates</Link>{sv?' från Overview för att gruppera öppna fynd per server och verifierad uppdatering. Fix visar KB-länken och verifierat buildnummer när underlag finns. Fäll ut raden för åtgärdssteg och enskilda CVE-ID.':' from Overview to group open findings by server and verified update. Fix links the KB and shows its verified fixed build when evidence is available. Expand a row for next steps and individual CVEs.'}</p>
   <p>{sv?'En bekräftad uppdatering bevisar inte att en valfri serverroll är installerad. Fynd utan verifierat underlag behöver utredas.':'A confirmed update target does not prove that an optional server role is installed. Findings without verified evidence require investigation.'}</p>
  </Stack></section>
  <section><h2>{sv?'3. Åtgärda och följ upp':'3. Remediate and follow up'}</h2><Stack gap={3}>
   <p>{sv?'Öppna ':'Open '}<Link href={guideHref('servers','#/advisories')}>Advisories</Link>{sv?' och fäll ut serverraden för att läsa build, KB och bedömningsunderlag. Använd Actions för att tilldela arbete och dokumentera status.':' and expand a server row to review its build, KB and assessment evidence. Use Actions to assign work and document status.'}</p>
   <p>{sv?'Importera en nyare verifierad observation efter patchning och kontrollera ombedömning och arbetshistorik. Reports & export ger rapporter för kopiering eller e-post, engångsnotiser och intern Excel-export.':'Import a newer verified observation after patching and review reassessment and work history. Reports & export provides copyable or sendable summaries, one-time notifications and internal Excel export.'}</p>
   <InlineNotification kind="info" lowContrast hideCloseButton title={sv?'Beacon uppgraderar inte servern.':'Beacon does not upgrade the server.'} subtitle={sv?'Registrera det buildnummer och den observationstid som faktiskt verifierats.':'Record the build and observation timestamp that were actually verified.'}/>
  </Stack></section>
 </Stack>;
}
