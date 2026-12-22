/* Thème choisi, appliqué avant le premier affichage. Sans choix : celui du système. */
(() => {
  let t = null;
  try { t = localStorage.getItem('theme'); } catch { /* stockage refusé */ }
  if (t !== 'dark' && t !== 'light') t = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  document.documentElement.dataset.theme = t;
})();
