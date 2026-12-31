/* Email newsletter sign-up (Kit). Put the Kit form number in FORM_ID to switch it on across the site.
   While it is empty, no form is shown and nothing is collected. The address goes straight to Kit, never to this site. */
(()=>{"use strict";
const FORM_ID="";
if(!/^\d+$/.test(FORM_ID))return;
document.querySelectorAll("[data-newsletter]").forEach((box,n)=>{
 const id="nl-email-"+n;
 box.innerHTML=`<h2>Get the weekly email</h2><p>The week’s most important threats and what to fix first. One email a week, free. Unsubscribe any time.</p>
 <form action="https://app.kit.com/forms/${FORM_ID}/subscriptions" method="post" target="_blank" rel="noopener"><label for="${id}">Email address</label><div><input id="${id}" type="email" name="email_address" autocomplete="email" placeholder="you@example.com" required><button type="submit">Sign up</button></div></form>
 <p class="nl-s">Your address goes to Kit, our email provider, and is used only for this newsletter. <a href="/privacy.html#newsletter">Privacy</a></p>`;
 box.hidden=false;
});
})();
