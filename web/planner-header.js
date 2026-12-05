(() => {
  const account = document.querySelector('.planner-account');
  const { plannerDid: did, plannerAccount: label } = document.documentElement.dataset;
  if (!account) return;
  const summary = account.querySelector('summary');
  const avatar = account.querySelector('.planner-avatar');
  const identity = account.querySelector('[data-account-label]');
  const signOut = account.querySelector('[data-sign-out]');
  if (label) {
    identity.textContent = label.startsWith('did:') ? label : '@' + label;
    avatar.textContent = label.startsWith('did:') ? 'P' : label[0].toUpperCase();
  }
  if (did) {
    const profile = new URL('https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile');
    profile.searchParams.set('actor', did);
    fetch(profile, { credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(5000) })
      .then(response => response.ok ? response.json() : null)
      .then(value => {
        if (value?.did !== did) return;
        if (label?.startsWith('did:') && /^[a-z0-9.-]+\.[a-z0-9-]+$/i.test(value.handle)) {
          identity.textContent = '@' + value.handle;
          avatar.textContent = value.handle[0].toUpperCase();
        }
        if (!URL.canParse(value.avatar)) return;
        const url = new URL(value.avatar);
        if (url.origin !== 'https://cdn.bsky.app' || url.username || url.password) return;
        const image = new Image();
        image.alt = '';
        image.referrerPolicy = 'no-referrer';
        image.onload = () => avatar.replaceChildren(image);
        image.src = url.href;
      })
      .catch(() => {});
  }
  document.addEventListener('click', event => {
    if (!account.contains(event.target)) account.open = false;
  });
  account.addEventListener('keydown', event => {
    if (event.key === 'Escape' && account.open) {
      account.open = false;
      summary.focus();
    }
  });
  signOut.hidden = !did;
  signOut.addEventListener('click', async () => {
    signOut.disabled = true;
    try {
      const response = await fetch('/planner/sign-out', { method: 'POST' });
      if (!response.ok) throw Error('Sign-out failed');
      location.assign('/planner');
    } catch {
      signOut.disabled = false;
      signOut.textContent = 'Retry sign out';
    }
  });
  account.querySelector('[data-connect-agent]').addEventListener('click', () => {
    if (!did) {
      location.assign('/agent');
      return;
    }
    account.open = false;
    const dialog = document.createElement('dialog');
    dialog.className = 'planner-agent-dialog';
    dialog.setAttribute('aria-labelledby', 'planner-connect-heading');
    dialog.innerHTML = '<h2 id="planner-connect-heading">Connect your agent</h2><p>Add Planner as a remote MCP server in your agent, then sign in with the same Atmosphere account and approve access. This connector can work with your plans, calendar, tasks, and reviews after you approve access.</p><p>For full Planner access, authorize the <code>planner:rhythms</code> scope.</p><label>MCP URL<input readonly></label><button type="button">Copy URL</button><button type="button">Close</button><p role="status"></p>';
    const url = dialog.querySelector('input');
    url.value = new URL('/mcp', location.origin).href;
    const [copy, close] = dialog.querySelectorAll('button');
    copy.addEventListener('click', async () => {
      const status = dialog.querySelector('[role=status]');
      try {
        await navigator.clipboard.writeText(url.value);
        status.textContent = 'MCP URL copied.';
      } catch {
        url.select();
        status.textContent = 'MCP URL selected. Copy it from the field above.';
      }
    });
    close.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => { dialog.remove(); summary.focus(); });
    document.body.append(dialog);
    dialog.showModal();
  });
})();
