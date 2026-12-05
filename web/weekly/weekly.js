const reflection = document.querySelector('#reflection-form');
if (reflection) {
  let dirty = Array.from(reflection.querySelectorAll('textarea')).some(field => field.value.trim());
  const status = document.querySelector('#save-status');
  reflection.addEventListener('input', () => {
    dirty = true;
    status.textContent = 'Unsaved changes';
  });
  reflection.addEventListener('submit', () => {
    dirty = false;
    status.textContent = 'Saving your reflection…';
  });
  addEventListener('beforeunload', event => {
    if (!dirty) return;
    event.preventDefault();
    event.returnValue = true;
  });
}

const dialog = document.querySelector('#agent-dialog');
if (dialog) {
  document.querySelector('#connect-agent').addEventListener('click', () => dialog.showModal());
  document.querySelector('#copy-agent-url').addEventListener('click', async () => {
    const endpoint = document.querySelector('#agent-url');
    const status = document.querySelector('#copy-status');
    try {
      await navigator.clipboard.writeText(endpoint.value);
      status.textContent = 'Connection URL copied.';
    } catch {
      endpoint.focus();
      endpoint.select();
      status.textContent = 'Select and copy the connection URL.';
    }
  });
}

const resume = document.querySelector('#resume-review');
if (resume) {
  resume.addEventListener('click', async () => {
    const period = reflection.elements.period.value;
    const status = document.querySelector('#save-status');
    try {
      const response = await fetch('/weekly?' + new URLSearchParams({period}), {cache:'no-store'});
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      const csrf = page.querySelector('#reflection-form input[name="csrf"]')?.value;
      const owner = page.querySelector('#reflection-form input[name="owner"]')?.value;
      if (owner && reflection.elements.owner.value && owner !== reflection.elements.owner.value) {
        status.textContent = 'Sign in with the account that started this reflection.';
        return;
      }
      if (!csrf) throw new Error('Sign-in needed');
      reflection.elements.csrf.value = csrf;
      document.querySelector('#save-reflection').disabled = false;
      resume.closest('.notice').remove();
      status.textContent = 'Signed in. Your answers are ready to save.';
    } catch {
      status.textContent = 'Finish signing in in the other tab, then try resuming.';
    }
  });
}
