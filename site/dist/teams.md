---
layout: page
title: "Kai for teams"
description: Using Kai on more than a few Macs? Tell us what your team needs, such as shared rules, a report for security reviews, setup help or a commercial license.
eyebrow: Teams
cta: false
lead: "Using Kai on more than a few Macs? Tell us what your team needs. We'll reply by email."
permalink: /teams/
---

What we can talk about:

- Kai on many Macs
- Shared rules
- A report for security reviews
- Help with setup
- Commercial licenses

<form id="teams-form" class="form" action="https://api.web3forms.com/submit" method="POST">
  <input type="hidden" name="access_key" value="<ACCESS_KEY>">
  <input type="hidden" name="subject" value="Kai for teams: new request">
  <input type="hidden" name="from_name" value="Kai website">
  <input type="hidden" name="redirect" value="https://sameehj.github.io/kai/teams/thanks/">
  <label class="field" for="t-name">Name <span>(required)</span></label>
  <input id="t-name" name="name" type="text" autocomplete="name" maxlength="200" required>
  <label class="field" for="t-email">Work email <span>(required)</span></label>
  <input id="t-email" name="email" type="email" autocomplete="email" maxlength="200" required>
  <label class="field" for="t-company">Company <span>(required)</span></label>
  <input id="t-company" name="company" type="text" autocomplete="organization" maxlength="200" required>
  <label class="field" for="t-macs">Macs that would use Kai</label>
  <select id="t-macs" name="macs">
    <option value="">Choose one</option>
    <option>1–5</option>
    <option>6–20</option>
    <option>21–100</option>
    <option>More than 100</option>
  </select>
  <fieldset>
    <legend>Agents you use</legend>
    <label class="check"><input type="checkbox" name="Agent: Claude Code" value="Yes"> Claude Code</label>
    <label class="check"><input type="checkbox" name="Agent: Codex" value="Yes"> Codex</label>
    <label class="check"><input type="checkbox" name="Agent: Grok Build" value="Yes"> Grok Build</label>
    <label class="check"><input type="checkbox" name="Agent: Other" value="Yes"> Other</label>
  </fieldset>
  <fieldset id="t-needs" aria-describedby="t-needs-error">
    <legend>What you need <span>(choose at least one)</span></legend>
    <label class="check"><input type="checkbox" name="Need: Kai on many Macs" value="Yes"> Kai on many Macs</label>
    <label class="check"><input type="checkbox" name="Need: Shared rules" value="Yes"> Shared rules</label>
    <label class="check"><input type="checkbox" name="Need: Security review report" value="Yes"> Security review report</label>
    <label class="check"><input type="checkbox" name="Need: Setup help" value="Yes"> Setup help</label>
    <label class="check"><input type="checkbox" name="Need: Commercial license" value="Yes"> Commercial license</label>
    <p id="t-needs-error" class="form-error" hidden>Choose at least one.</p>
  </fieldset>
  <label class="field" for="t-more">Anything else <span>(optional, up to 2,000 characters)</span></label>
  <textarea id="t-more" name="message" rows="5" maxlength="2000"></textarea>
  <div class="h-captcha" data-captcha="true" data-theme="dark"></div>
  <button class="btn btn-primary" type="submit">Send</button>
  <p id="t-status" class="form-status" role="status" aria-live="polite"></p>
</form>

<p class="source-note">We use your details only to reply. The form is sent through Web3Forms, and hCaptcha checks that you're a person. <a href="{{ '/privacy/#if-you-contact-us' | relative_url }}">More in our privacy page</a>.</p>

<script src="https://web3forms.com/client/script.js" async defer></script>
<script src="{{ '/assets/teams.js' | relative_url }}" defer></script>
