// Landing page form: POST /api/public/feedback. Messages are written with textContent only.
(function () {
  var form = document.getElementById('fb-form'), status = document.getElementById('fb-status');
  if (!form) return;
  function say(text, bad) { status.textContent = text; status.className = 'fb-status' + (bad ? ' bad' : ''); }
  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var f = form.elements, button = form.querySelector('button');
    var body = { kind: f.kind.value, message: f.message.value.trim(), email: f.email.value.trim(),
                 updates: f.updates.checked, website: f.website.value };
    if (!body.message) return say('Write a message first.', true);
    if (body.updates && !body.email) return say('Add an email address to get updates.', true);
    button.disabled = true;
    say('Sending...');
    fetch('/api/public/feedback', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) {
        if (r.ok) { form.reset(); return say('Thank you. Your message is in.'); }
        return r.json().catch(function () { return {}; }).then(function (j) {
          say(typeof j.detail === 'string' ? j.detail : 'Could not send. Please try again.', true);
        });
      })
      .catch(function () { say('Could not send. Check your connection and try again.', true); })
      .then(function () { button.disabled = false; });
  });
})();
