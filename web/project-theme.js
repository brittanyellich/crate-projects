// Applies the Projects appearance choice (System, Light or Dark) before first paint.
(() => {
  let choice = null;
  try { choice = localStorage.getItem('projects-theme'); } catch {}
  if (choice === 'light' || choice === 'dark') document.documentElement.dataset.theme = choice;
})();
