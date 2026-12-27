/* Appended to the page by check.py: presses its buttons and reads back what stands there. */
(async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const text = el => el ? el.innerText.replace(/\s+/g, ' ').trim() : '';
  const press = async el => { el.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true, button: 0})); await wait(20); };
  const all = (q, el = document) => [...el.querySelectorAll(q)];
  const button = (q, words) => all(q).find(b => text(b).startsWith(words));
  let last = 0, hellos = 0;
  es.addEventListener('message', m => { last = Date.now(); hellos += JSON.parse(m.data).t === 'hello'; });

  const heads = () => all('th button').map(b => b.dataset.sort);
  /* each source: its name, what stands beside it, whether it is a process of this host, the number, whether it is open, where it goes, and its columns */
  const beside = (name, small) => small ? name.slice(0, -small.length).trim() : name;
  function sources() {
    return all('tbody:not(.more)').flatMap(b => all('.m, .s', b).map(tr => {
      const who = tr.querySelector('.who'), cells = Object.fromEntries(heads().map((k, i) => [k, text(tr.cells[i])]));
      return {...tr.classList.contains('s') && cells, name: text(who.querySelector('.p')), small: text(who.querySelector('small:not(.to)')), count: +text(tr.querySelector('.num')), proc: !tr.classList.contains('m'), open: tr.classList.contains('open'), icon: who.querySelector('.kind')?.dataset.kind || '',
        to: text(who.querySelector('.to')), out: all('.route', tr).map(text).join(' ') || cells.out};
    }));
  }
  /* each row that is open, by the names of its columns, under the names of its machine and its source; what is small in a cell is under the name with _ */
  function table() {
    const names = heads(), got = [];
    let machine, small, source;
    for (const tr of all('tbody tr:not(.rest)')) {
      const who = tr.querySelector('.who');
      if (tr.classList.contains('m')) { small = text(who.querySelector('small:not(.to)')); machine = source = text(who.querySelector('.p')); }
      if (tr.classList.contains('m') || tr.classList.contains('s')) { if (!tr.classList.contains('m')) source = text(who.querySelector('.p')); continue; }
      const row = {source, source_: source === machine && small ? small : machine};
      all('td', tr).slice(0, names.length).forEach((td, i) => {
        const more = td.querySelector('small'), name = names[i];
        row[name] = beside(text(td), text(more)); if (more) row[name + '_'] = text(more);
      });
      got.push(row);
    }
    return got;
  }
  /* with every source open and nothing left out */
  async function everything() {
    for (let b; b = document.querySelector('[data-more]') || document.querySelector('.s:not(.open)');) act(b);
    await wait(20);
    return table();
  }
  const source = name => all('.s').find(tr => text(tr.querySelector('.who .p')) === name);
  const does = {
    turn: async name => { await press(document.querySelector(`[data-tab=${name}]`)); return table(); },
    tab: async name => { await does.turn(name); return everything(); },
    tabs: () => Object.fromEntries(all('#tabs button').map(b => [b.dataset.tab, +text(b.querySelector('b'))])),
    sources,
    more: async () => { await press(document.querySelector('[data-more]')); return sources(); },
    open: async name => { await press(source(name)); return table(); },
    rows: table,
    order: () => all('th[aria-sort] button').map(b => b.dataset.sort),
    /* a finger on a source: put down and lifted, or put down and moved to scroll */
    touch: async (name, lifted) => {
      const el = source(name).querySelector('.p'), r = el.getBoundingClientRect(), at = {bubbles: true, button: 0, pointerType: 'touch', clientX: r.left + 2, clientY: r.top + 2};
      el.dispatchEvent(new PointerEvent('pointerdown', at)); await wait(20);
      el.dispatchEvent(new PointerEvent(lifted ? 'pointerup' : 'pointercancel', at)); await wait(20);
      return sources();
    },
    /* the keyboard: what has the focus keeps it when the page is drawn anew */
    keys: async name => { source(name).querySelector('button').focus(); document.activeElement.click(); await wait(20); return [text(document.activeElement), table()]; },
    sort: async by => { await press(document.querySelector(`[data-sort=${by}]`)); return table(); },
    press: async (column, words) => { await press(all('.c button').find(b => text(b) === words && b.matches({out: '.route', rule: '.rule'}[column]))); return everything(); },
    picked: () => all('#picked button').map(text),
    drop: async words => { await press(button('#picked button', words)); return everything(); },
    version: () => text(document.getElementById('version')),
    lost: () => text(document.querySelector('.lost')),
    internal: async () => { await press(document.getElementById('internal')); return everything(); },
    pause: () => press(document.getElementById('pause')),
    lang: () => press(document.getElementById('lang')),
    look: async words => { const q = document.getElementById('q'); q.value = words; q.dispatchEvent(new Event('input')); await wait(20); return table(); },
    filter: async words => { await does.look(words); return everything(); },
    forget: () => { forget(); paint(); },
    /* how many devices, addresses and names of machines it holds */
    held: () => [devices.size, byAddr.size, machines.size],
    /* what each open row says to one who points at its name */
    hints: () => all('.c .name').map(td => td.title.split('\n')),
    /* what each icon says to one who cannot see it, and to one who points at its source */
    icons: () => all('.kind').map(k => [text(k.parentNode.querySelector('.p')), k.getAttribute('aria-label'), k.parentNode.title]),
    /* every text in the table and the bar: whether it is in mono, and its contrast to what is behind it (WCAG 2.2, 1.4.3) */
    texts: () => {
      const light = c => c.slice(0, 3).map(x => x / 255).map(x => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4).reduce((a, x, i) => a + x * [0.2126, 0.7152, 0.0722][i], 0);
      const color = s => s.match(/[\d.]+/g).map(Number), behind = el => { const c = color(getComputedStyle(el).backgroundColor); return c.length === 3 ? c : behind(el.parentNode); };
      const got = [], walk = document.createTreeWalker(document.querySelector('main'), NodeFilter.SHOW_TEXT);
      for (let n; n = walk.nextNode();) {
        const el = n.parentNode, r = el.getBoundingClientRect(), s = getComputedStyle(el);
        if (!n.data.trim() || !r.width) continue;
        const [a, b] = [light(color(s.color)), light(behind(el))].sort((x, y) => y - x);
        got.push({text: n.data.trim(), mono: s.fontFamily.startsWith('GSC') || s.fontFamily.startsWith('"GSC"'), contrast: (a + 0.05) / (b + 0.05), of: el.closest('td, .bar, .picked, th')?.className || el.tagName});
      }
      return {got, loaded: document.fonts.check('14px GSC') && [...document.fonts].filter(f => f.status === 'loaded').map(f => f.family.replaceAll('"', '')).sort()};
    },
    /* the terms of each language, and of what kind each is */
    terms: () => Object.fromEntries(Object.entries(T).map(([l, terms]) => [l, Object.fromEntries(Object.entries(terms).map(([k, v]) => [k, typeof v === 'string' ? v.trim() && 'text' : typeof v]))])),
    /* what of the head, sorted by any of it, the outbounds, the numbers and the times reaches out of its cell, or has text that reaches out of it; and the bar */
    cut: () => all('th').map(th => th.setAttribute('aria-sort', 'descending')) && all('.bar, #version, th button, td .route, td.num, td.time').filter(el => {
      if (el.matches('.bar, #version')) return el.scrollWidth > el.clientWidth;
      const a = el.getBoundingClientRect(), b = (el.matches('td') ? el.parentNode : el).closest('th, td, tr').getBoundingClientRect();
      return a.width && (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).display !== 'inline' || a.left < b.left - 1 || a.right > b.right + 1 || a.top < b.top - 1 || a.bottom > b.bottom + 1);
    }).map(text),
    text: () => text(document.body),
    ran: () => window.ran || false,
  };
  const {streams, steps} = await (await fetch('steps')).json(), results = [];
  while (hellos < streams || Date.now() - last < 400) await wait(50);
  await wait(300);
  for (const [what, ...args] of steps) results.push(await does[what](...args) ?? null);
  await fetch('result', {method: 'POST', body: JSON.stringify(results)});
})().catch(e => fetch('result', {method: 'POST', body: JSON.stringify({error: String(e.stack || e)})}));
