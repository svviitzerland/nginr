(() => {
  // copy buttons: on command lines and on every docs code block
  document.querySelectorAll('.prose pre').forEach(pre => {
    const b = document.createElement('button');
    b.className = 'copy';
    b.type = 'button';
    b.textContent = 'Copy';
    pre.appendChild(b);
  });
  document.addEventListener('click', e => {
    const b = e.target.closest('.copy');
    if (!b) return;
    const code = b.parentElement.querySelector('code');
    if (!code || !navigator.clipboard) return;
    navigator.clipboard.writeText(code.innerText.trim()).then(() => {
      b.textContent = 'Copied';
      b.classList.add('done');
      setTimeout(() => { b.textContent = 'Copy'; b.classList.remove('done'); }, 1400);
    });
  });

  // docs: section menu on small screens
  const menu = document.querySelector('.doc-menu');
  const side = document.querySelector('.side');
  if (menu && side) {
    menu.addEventListener('click', () => {
      menu.setAttribute('aria-expanded', String(side.classList.toggle('open')));
    });
    side.addEventListener('click', e => {
      if (e.target.closest('a')) { side.classList.remove('open'); menu.setAttribute('aria-expanded', 'false'); }
    });
  }

  // docs: mark the section being read
  const sections = [...document.querySelectorAll('.prose section[id]')];
  if (sections.length && side) {
    const links = [...side.querySelectorAll('a')];
    const spy = new IntersectionObserver(entries => {
      entries.forEach(en => {
        if (!en.isIntersecting) return;
        links.forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + en.target.id));
      });
    }, { rootMargin: '-15% 0px -75% 0px' });
    sections.forEach(s => spy.observe(s));
  }
})();
