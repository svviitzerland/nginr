(() => {
  const nav = document.querySelector('.nav');
  const onScroll = () => nav && nav.classList.toggle('scrolled', scrollY > 8);
  addEventListener('scroll', onScroll, { passive: true }); onScroll();

  const menu = document.querySelector('.menu-btn');
  const links = document.querySelector('.nav-links');
  if (menu && links) menu.addEventListener('click', () => links.classList.toggle('open'));

  const docMenu = document.querySelector('.doc-menu');
  const side = document.querySelector('.side');
  if (docMenu && side) docMenu.addEventListener('click', () => side.classList.toggle('open'));

  // copy buttons: on .install and on every docs code block
  document.querySelectorAll('.prose pre').forEach(pre => {
    const b = document.createElement('button');
    b.className = 'copy'; b.type = 'button'; b.textContent = 'Copy';
    b.dataset.copy = pre.querySelector('code') ? pre.querySelector('code').innerText : pre.innerText;
    pre.appendChild(b);
  });
  document.addEventListener('click', e => {
    const b = e.target.closest('.copy');
    if (!b) return;
    const text = b.dataset.copy || (b.parentElement.querySelector('code') || {}).innerText || '';
    navigator.clipboard.writeText(text.trim()).then(() => {
      const t = b.textContent; b.textContent = 'Copied'; b.classList.add('done');
      setTimeout(() => { b.textContent = t; b.classList.remove('done'); }, 1400);
    });
  });

  // reveal on scroll and grow benchmark bars
  const io = new IntersectionObserver(entries => {
    entries.forEach(en => {
      if (!en.isIntersecting) return;
      en.target.classList.add('in');
      io.unobserve(en.target);
    });
  }, { threshold: 0.15 });
  document.querySelectorAll('.reveal').forEach(el => io.observe(el));

  // docs: highlight current section in sidebar and toc
  const marks = [...document.querySelectorAll('.prose section[id]')];
  if (marks.length) {
    const sideLinks = [...document.querySelectorAll('.side a, .toc a')];
    const spy = new IntersectionObserver(entries => {
      entries.forEach(en => {
        if (!en.isIntersecting) return;
        sideLinks.forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + en.target.id));
      });
    }, { rootMargin: '-20% 0px -70% 0px' });
    marks.forEach(m => spy.observe(m));
  }
})();
