// Shared script for the server-rendered Projects sign-in and consent pages.
// Profiles and handle suggestions come from the public Bluesky AppView.
(() => {
  const appView = 'https://public.api.bsky.app/xrpc/';
  const validHandle = handle => typeof handle === 'string' && handle !== 'handle.invalid' && !handle.startsWith('did:');
  const avatarUrl = value => URL.canParse(value ?? '') && new URL(value).origin === 'https://cdn.bsky.app' ? value : '';
  const profiles = new Map();

  function getProfile(did) {
    if (!/^did:(plc:[a-z2-7]{24}|web:[a-z0-9.-]+)$/.test(did)) return Promise.resolve(null);
    if (!profiles.has(did)) {
      const url = appView + 'app.bsky.actor.getProfile?' + new URLSearchParams({actor: did});
      profiles.set(did, fetch(url, {credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(5000)})
        .then(response => response.ok ? response.json() : null)
        .then(profile => profile?.did === did ? profile : null)
        .catch(() => null));
    }
    return profiles.get(did);
  }

  function setAvatar(slot, url, fallback) {
    slot.textContent = fallback.slice(0, 1).toUpperCase();
    if (!url) return;
    const image = new Image();
    image.alt = '';
    image.referrerPolicy = 'no-referrer';
    image.onload = () => slot.replaceChildren(image);
    image.src = url;
  }

  // Fill an account card rendered by the server: display name, @handle, avatar.
  // Falls back to the handle and its initial, and never shows the DID.
  function showProfile(card, profile) {
    const name = card.querySelector('[data-name]');
    const handleLine = card.querySelector('[data-handle]');
    const handle = validHandle(profile?.handle) ? profile.handle : '';
    if (handle) {
      name.textContent = profile.displayName?.trim() || handle;
      handleLine.textContent = '@' + handle;
      handleLine.hidden = name.textContent === handle;
    }
    const avatar = card.querySelector('.avatar');
    if (avatar) setAvatar(avatar, avatarUrl(profile?.avatar), handle || name.textContent);
  }

  for (const card of document.querySelectorAll('[data-profile]')) {
    getProfile(card.dataset.profile).then(profile => profile && showProfile(card, profile));
  }
  for (const owner of document.querySelectorAll('[data-owner]')) {
    getProfile(owner.dataset.owner).then(profile => {
      if (validHandle(profile?.handle)) owner.textContent = '@' + profile.handle;
    });
  }

  // A pasted Space invitation names the Space owner; show who that is.
  const invitation = document.querySelector('input[name="project_invitation"][type="text"]');
  const invitationOwner = document.getElementById('invitation-owner');
  if (invitation && invitationOwner) {
    const update = () => {
      const did = invitation.value.trim().match(/^at:space\/(did:[a-z0-9:.-]+)\//i)?.[1];
      invitationOwner.hidden = true;
      if (!did) return;
      getProfile(did).then(profile => {
        if (invitation.value.trim().indexOf(did) < 0 || !validHandle(profile?.handle)) return;
        invitationOwner.querySelector('[data-owner-handle]').textContent = '@' + profile.handle;
        invitationOwner.hidden = false;
      });
    };
    invitation.addEventListener('input', update);
    update();
  }

  // Handle typeahead, the same pattern as the board's sign-in field
  // (crate-social's handle-typeahead.js): ARIA combobox, arrow keys move,
  // Enter picks, Escape closes.
  function handleTypeahead(input, {limit = 6} = {}) {
    const list = document.createElement('ul');
    list.id = input.id + '-suggestions';
    list.className = 'handle-typeahead';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', 'Matching accounts');
    list.hidden = true;
    (input.closest('label') ?? input).after(list);
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-controls', list.id);
    input.setAttribute('aria-expanded', 'false');
    let actors = [];
    let active = -1;
    let timer;
    let request;
    const close = () => {
      list.hidden = true;
      active = -1;
      input.setAttribute('aria-expanded', 'false');
      input.removeAttribute('aria-activedescendant');
    };
    const highlight = index => {
      active = index;
      for (const [i, option] of [...list.children].entries()) option.setAttribute('aria-selected', String(i === index));
      if (index >= 0) {
        input.setAttribute('aria-activedescendant', list.children[index].id);
        list.children[index].scrollIntoView({block: 'nearest'});
      } else input.removeAttribute('aria-activedescendant');
    };
    const choose = actor => {
      input.value = actor.handle;
      close();
      input.dispatchEvent(new Event('input', {bubbles: true}));
    };
    const render = () => {
      list.replaceChildren(...actors.map((actor, index) => {
        const option = document.createElement('li');
        option.id = list.id + '-' + index;
        option.setAttribute('role', 'option');
        option.setAttribute('aria-selected', 'false');
        const avatar = document.createElement('span');
        avatar.className = 'avatar';
        setAvatar(avatar, avatarUrl(actor.avatar), (actor.displayName?.trim() || actor.handle));
        const text = document.createElement('span');
        const name = document.createElement('strong');
        name.textContent = actor.displayName?.trim() || actor.handle;
        const handle = document.createElement('small');
        handle.textContent = '@' + actor.handle;
        text.append(name, handle);
        option.append(avatar, text);
        option.addEventListener('mousedown', event => {
          event.preventDefault();
          choose(actor);
        });
        return option;
      }));
      list.hidden = !actors.length;
      input.setAttribute('aria-expanded', String(actors.length > 0));
      active = -1;
      input.removeAttribute('aria-activedescendant');
    };
    async function search(query) {
      request?.abort();
      request = new AbortController();
      try {
        const url = appView + 'app.bsky.actor.searchActorsTypeahead?' + new URLSearchParams({q: query, limit: String(limit)});
        const response = await fetch(url, {credentials: 'omit', referrerPolicy: 'no-referrer',
          signal: AbortSignal.any([request.signal, AbortSignal.timeout(5000)])});
        if (!response.ok) return;
        const body = await response.json();
        actors = (body.actors ?? []).filter(actor => validHandle(actor.handle));
        if (document.activeElement === input) render();
      } catch {
        // Suggestions are optional; typing a full handle still works.
      }
    }
    input.addEventListener('input', event => {
      if (!event.isTrusted) return;
      clearTimeout(timer);
      const query = input.value.trim().replace(/^@/, '');
      if (query.length < 2 || query.startsWith('did:')) {
        request?.abort();
        actors = [];
        return close();
      }
      timer = setTimeout(() => search(query), 200);
    });
    input.addEventListener('keydown', event => {
      if (list.hidden) return;
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const step = event.key === 'ArrowDown' ? 1 : -1;
        highlight(active < 0 && step < 0 ? actors.length - 1 : (active + step + actors.length) % actors.length);
      } else if (event.key === 'Enter' && active >= 0) {
        event.preventDefault();
        choose(actors[active]);
      } else if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        close();
      }
    });
    input.addEventListener('blur', close);
  }
  for (const input of document.querySelectorAll('input[data-handle-typeahead]')) handleTypeahead(input);
})();
