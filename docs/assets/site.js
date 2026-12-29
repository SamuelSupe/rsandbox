const zh = document.documentElement.lang === 'zh-CN';
const select = (selector, parent = document) => parent.querySelector(selector);
const all = (selector, parent = document) => [...parent.querySelectorAll(selector)];

function setupMenus() {
  const menus = all('[aria-controls][aria-expanded]');
  const details = all('.dropdown');
  function toggle(button, open) {
    button.setAttribute('aria-expanded', String(open));
    document.getElementById(button.getAttribute('aria-controls')).classList.toggle('open', open);
    if (button.classList.contains('mobile-menu')) {
      select('use', button).setAttribute('href', open ? '#i-close' : '#i-menu');
    }
  }
  function closeOthers(target) {
    for (const dropdown of details) {
      if (!dropdown.contains(target)) dropdown.open = false;
    }
    for (const button of menus) {
      const panel = document.getElementById(button.getAttribute('aria-controls'));
      if (!button.contains(target) && !panel.contains(target) && panel.classList.contains('open')) {
        toggle(button, false);
      }
    }
  }
  for (const button of menus) {
    button.addEventListener('click', () => toggle(button, button.getAttribute('aria-expanded') !== 'true'));
  }
  document.addEventListener('click', event => {
    closeOthers(event.target.closest('a') ? null : event.target);
    if (event.target.closest('.local-nav a')) select('.local-nav').open = false;
  });
  document.addEventListener('focusin', event => closeOthers(event.target));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !select('dialog[open]')) {
      const trigger = select('.dropdown[open] summary, button[aria-expanded="true"]');
      closeOthers(null);
      trigger?.focus();
    }
  });
  function keepSection() {
    // The initial fragment can precede :target. Legacy Chinese anchors live inside a heading.
    const current = document.getElementById(location.hash.slice(1)) || select(':target');
    const heading = current?.closest('h2, h3') || current;
    for (const link of all('.languages a')) link.hash = heading?.id || '';
  }
  keepSection();
  window.addEventListener('pageshow', keepSection);
  window.addEventListener('hashchange', keepSection);
}

function setupFilm() {
  const dialog = select('.film-dialog');
  if (!dialog?.showModal) return;
  const link = select('.film-link');
  const video = select('video', dialog);
  link.addEventListener('click', event => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    dialog.showModal();
    if (!video.src || video.error) {
      video.poster = video.dataset.poster;
      video.src = link.href;
    }
    video.play().catch(() => {
      // Leave native controls and the direct link available if playback is blocked.
    });
  });
  select('a', dialog).addEventListener('click', () => video.pause());
  select('button', dialog).addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener('close', () => {
    video.pause();
    video.currentTime = 0;
  });
}

function setupExamples() {
  const tabs = all('[role=tab]');
  function activate(active) {
    for (const tab of tabs) {
      tab.setAttribute('aria-selected', String(active === tab));
      tab.tabIndex = active === tab ? 0 : -1;
      document.getElementById(tab.getAttribute('aria-controls')).hidden = active !== tab;
    }
    active.focus({ preventScroll: true });
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', event => {
      const position = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (position === undefined) return;
      event.preventDefault();
      activate(tabs[(position + tabs.length) % tabs.length]);
    });
  });
}

function setupCopy() {
  for (const block of all('div.highlighter-rouge, figure.highlight')) {
    const copy = document.createElement('button');
    copy.className = 'copy-code';
    copy.type = 'button';
    copy.setAttribute('aria-label', zh ? '复制代码' : 'Copy code');
    copy.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-copy"/></svg><span aria-live="polite"></span>';
    const message = select('span', copy);
    const symbol = select('use', copy);
    if (block.matches('div.highlighter-rouge')) {
      const header = document.createElement('div');
      header.className = 'code-header';
      const language = [...block.classList].find(name => name.startsWith('language-'))?.slice(9) || '';
      header.textContent = { sh: 'Shell', bash: 'Bash', python: 'Python', typescript: 'TypeScript' }[language] || language;
      header.append(copy);
      block.prepend(header);
    } else {
      block.append(copy);
    }
    let reset;
    copy.addEventListener('click', async () => {
      const snippet = select('pre code', block);
      try {
        await navigator.clipboard.writeText(snippet.textContent.trimEnd());
        symbol.setAttribute('href', '#i-check');
        message.textContent = zh ? '已复制' : 'Copied';
      } catch {
        // Plain HTTP previews may not have clipboard access.
        window.getSelection().selectAllChildren(snippet);
        message.textContent = zh ? '请手动复制' : 'Copy manually';
      }
      clearTimeout(reset);
      reset = setTimeout(() => {
        symbol.setAttribute('href', '#i-copy');
        message.textContent = '';
      }, 1800);
    });
  }
}

function setupToc() {
  const headings = all('article h2[id], article h3[id]');
  if (!headings.length) return;
  const nav = select('.toc nav');
  const inline = select('.local-nav nav');
  const links = headings.map(heading => {
    const link = document.createElement('a');
    link.href = '#' + heading.id;
    link.textContent = heading.textContent;
    if (heading.tagName === 'H3') link.className = 'sub';
    nav.append(link);
    inline.append(link.cloneNode(true));
    return link;
  });
  let active = -1;
  function update() {
    const end = window.scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
    const top = select('.masthead').offsetHeight + 80;
    const next = end ? headings.length - 1 : Math.max(0, headings.findLastIndex(h => h.getBoundingClientRect().top <= top));
    if (active === next) return;
    links[active]?.classList.remove('active');
    links[next].classList.add('active');
    active = next;
  }
  update();
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
}

function setupSearch() {
  const dialog = select('.search-dialog');
  const query = select('#query');
  const results = select('.search-results');
  const pages = all('a', results).map(a => ({ href: a.href, title: a.textContent }));
  const shortcut = select('.search-open kbd');
  if (!/Mac|iPhone|iPad/.test(navigator.platform)) shortcut.textContent = 'Ctrl K';
  let index;
  let selected = -1;
  let unavailable = false;

  // Index the rendered headings on first use, including translated architecture diagrams.
  async function readPage(page) {
    const response = await fetch(page.href);
    if (!response.ok) throw new Error(response.status);
    const article = select('article', new DOMParser().parseFromString(await response.text(), 'text/html'));
    const entries = [];
    let current;
    for (const node of article.children) {
      if (node.matches('details')) continue;
      if (node.matches('h1,h2,h3')) {
        current = { title: node.textContent, href: page.href, parent: '', text: '' };
        if (node.id) {
          current.href += '#' + node.id;
          current.parent = page.title;
        }
        entries.push(current);
      } else if (current) {
        current.text += ' ' + node.textContent.toLowerCase();
      }
    }
    return entries;
  }

  function show() {
    const term = query.value.toLowerCase().trim();
    const matches = term && index ? index
      .filter(entry => (entry.title.toLowerCase() + entry.text).includes(term))
      .sort((a, b) => Number(b.title.toLowerCase().includes(term)) - Number(a.title.toLowerCase().includes(term))) : pages;
    selected = -1;
    results.replaceChildren();
    if (!matches.length || unavailable) {
      const note = document.createElement('p');
      note.textContent = unavailable
        ? (zh ? '部分文档暂时无法搜索。' : 'Some guides could not be searched.')
        : (zh ? '未找到结果，请尝试其他关键词。' : 'No results. Try another search.');
      results.append(note);
    }
    for (const item of matches) {
      const link = document.createElement('a');
      link.href = item.href;
      if (item.parent) {
        const group = document.createElement('small');
        group.textContent = item.parent;
        link.append(group);
      }
      link.append(item.title);
      results.append(link);
    }
    results.scrollTop = 0;
  }

  async function open() {
    if (select('dialog[open]')) return;
    dialog.showModal();
    query.value = '';
    show();
    query.focus();
    if (!index || unavailable) {
      const loaded = await Promise.allSettled(pages.map(readPage));
      unavailable = loaded.some(entry => entry.status === 'rejected');
      index = loaded.flatMap(entry => entry.value || []);
      show();
    }
  }
  select('.search-open').addEventListener('click', open);
  dialog.addEventListener('click', event => {
    if (event.target === dialog || event.target.closest('a')) dialog.close();
  });
  document.addEventListener('keydown', event => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      open();
    }
  });
  query.addEventListener('input', show);
  query.addEventListener('keydown', event => {
    const links = all('a', results);
    if (event.key === 'Enter') {
      event.preventDefault();
      if (!query.value || index) links[Math.max(0, selected)]?.click();
    }
    if (!links.length || !['ArrowDown', 'ArrowUp'].includes(event.key)) return;
    event.preventDefault();
    links[selected]?.classList.remove('selected');
    selected = event.key === 'ArrowDown' ? (selected + 1) % links.length : (selected <= 0 ? links.length : selected) - 1;
    links[selected].classList.add('selected');
    links[selected].scrollIntoView({ block: 'nearest' });
  });
}

setupMenus();
setupFilm();
setupExamples();
setupCopy();
setupToc();
setupSearch();
