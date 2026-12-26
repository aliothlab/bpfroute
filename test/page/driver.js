/* Appended to the page by check.py: presses its buttons and reads back what stands there. */
(async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const text = el => el ? el.innerText.replace(/\s+/g, ' ').trim() : '';
  const press = async el => { el.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true, button: 0})); await wait(20); };
  const all = (q, el = document) => [...el.querySelectorAll(q)];
  const button = (q, words) => all(q).find(b => text(b).startsWith(words));
  let last = 0, hellos = 0;
  es.addEventListener('message', m => { last = Date.now(); hellos += JSON.parse(m.data).t === 'hello'; });

  /* each source: the name of the machine, what stands beside it, the name of the process if it is this host's, the number, whether it is open */
  const beside = (name, small) => small ? name.slice(0, -small.length).trim() : name;
  function sources() {
    return all('tbody:not(.more)').flatMap(b => all('.m, .s', b).map(tr => {
      const who = tr.querySelector('.who'), small = text(who.querySelector('small'));
      return {name: beside(text(who), small), small, count: +text(tr.querySelector('.num')), proc: !tr.classList.contains('m'), open: tr.classList.contains('open'),
        to: text(tr.querySelector('.wide2')), out: all('.route', tr).map(text).join(' ')};
    }));
  }
  /* each row that is open, by the names of its columns, under the names of its machine and its source; what is small in a cell is under the name with _ */
  function table() {
    const names = all('th button').map(b => b.dataset.sort), got = [];
    let machine, small, source;
    for (const tr of all('tbody tr:not(.rest)')) {
      const who = tr.querySelector('.who');
      if (tr.classList.contains('m')) { small = text(who.querySelector('small')); machine = source = beside(text(who), small); }
      if (tr.classList.contains('m') || tr.classList.contains('s')) { if (!tr.classList.contains('m')) source = text(who); continue; }
      const row = {source, source_: source === machine && small ? small : machine};
      all('td', tr).slice(0, names.length).forEach((td, i) => {
        const more = td.querySelector('small'), name = i ? names[i] : 'kind';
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
  const source = name => all('.s').find(tr => beside(text(tr.querySelector('.who')), text(tr.querySelector('.who small'))) === name);
  const does = {
    turn: async name => { await press(document.querySelector(`[data-tab=${name}]`)); return table(); },
    tab: async name => { await does.turn(name); return everything(); },
    tabs: () => Object.fromEntries(all('#tabs button').map(b => [b.dataset.tab, +text(b.querySelector('b'))])),
    sources,
    more: async () => { await press(document.querySelector('[data-more]')); return sources(); },
    open: async name => { await press(source(name)); return table(); },
    rows: table,
    heads: () => all('th[aria-sort] button').map(b => b.dataset.sort),
    /* a finger on a source: put down and lifted, or put down and moved to scroll */
    touch: async (name, lifted) => {
      const el = source(name).querySelector('.wide2, .p'), r = el.getBoundingClientRect(), at = {bubbles: true, button: 0, pointerType: 'touch', clientX: r.left + 2, clientY: r.top + 2};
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
    lost: () => text(document.querySelector('.lost')),
    internal: async () => { await press(document.getElementById('internal')); return everything(); },
    pause: () => press(document.getElementById('pause')),
    lang: () => press(document.getElementById('lang')),
    look: async words => { const q = document.getElementById('q'); q.value = words; q.dispatchEvent(new Event('input')); await wait(20); return table(); },
    filter: async words => { await does.look(words); return everything(); },
    forget: () => { forget(); paint(); },
    /* what of the head, the outbounds, the numbers and the times reaches out of its cell, or has text that reaches out of it */
    cut: () => all('th button, td .route, td.num, td.time').filter(el => {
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
