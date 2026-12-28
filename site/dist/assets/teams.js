// The form on /teams/. Without this file it's an ordinary form post.
(function () {
  var form = document.getElementById('teams-form');
  if (!form || !window.fetch || !window.FormData) return;
  var button = form.querySelector('button[type="submit"]');
  var status = document.getElementById('t-status');
  var needs = document.getElementById('t-needs');
  var needsError = document.getElementById('t-needs-error');

  function say(text, bad) {
    status.textContent = text;
    status.className = 'form-status' + (bad ? ' bad' : '');
  }
  function needsOk() {
    var ok = !!needs.querySelector('input:checked');
    needsError.hidden = ok;
    return ok;
  }
  function newCheck() {   // each answer to the check works once
    try { if (window.hcaptcha) window.hcaptcha.reset(); } catch (e) { /* not loaded */ }
  }
  needs.addEventListener('change', needsOk);

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    if (button.disabled) return;
    if (!needsOk()) {
      say('Choose at least one thing you need.', true);
      needs.querySelector('input').focus();
      return;
    }
    var data = new FormData(form);   // includes h-captcha-response
    if (!data.get('h-captcha-response')) {
      say("Please confirm that you're a person, then send again.", true);
      return;
    }
    data.delete('redirect');         // with it, the answer is a page, not a result
    button.disabled = true;
    button.textContent = 'Sending…';
    say('Sending…');
    fetch(form.action, { method: 'POST', body: data, headers: { Accept: 'application/json' } })
      .then(function (r) { return r.json().then(function (j) { return r.ok && j.success === true; }); })
      .catch(function () { return false; })
      .then(function (sent) {
        button.disabled = false;
        button.textContent = 'Send';
        newCheck();
        if (sent) {
          form.reset();
          say("Thanks. We'll reply by email, usually within two working days.");
        } else {
          say("That didn't send. Please try again in a minute.", true);
        }
      });
  });
})();
