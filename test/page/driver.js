/* Appended to the page by check.py: presses its buttons and reads back what stands there. */
(async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const text = el => el ? el.innerText.replace(/\s+/g, ' ').trim() : '';
  const press = async el => { el.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true, button: 0})); await wait(20); };
  const nav = q => document.querySelectorAll('#nav ' + q);
  let last = 0, hellos = 0;
  es.addEventListener('message', m => { last = Date.now(); hellos += JSON.parse(m.data).t === 'hello'; });

  function rows() {
    return [...document.querySelectorAll('#page .row')].map(r => ({
      name: text(r.querySelector('.name')).replace(/ ?(局域网|组播|广播|环回)$/, ''),
      meta: [...r.querySelectorAll('.meta')].map(text).join(' / '),
      route: text(r.querySelector('.route')), rule: r.querySelector('.route')?.title || '',
      state: text(r.querySelector('.state')), live: r.classList.contains('live'), child: r.classList.contains('child')}));
  }
  async function everything() {
    while (document.getElementById('more')) await press(document.getElementById('more'));
    return rows();
  }
  async function outline() {
    const out = {chips: [...document.querySelectorAll('#chips .chip')].map(text), groups: {}};
    const ids = [...nav('.group[data-group]')].flatMap(g => [...g.querySelectorAll('button')].map(b => [g.dataset.group, b.dataset.src]));
    for (const g of nav('.group[data-group]')) out.groups[g.dataset.group] = {label: text(g.querySelector('h2')), items: []};
    for (const [group, id] of ids) {
      const button = () => [...nav('button')].find(b => b.dataset.src === id);
      const b = button(), small = b.querySelector('small'), item = {name: text(b.querySelector('span')), count: text(b.querySelector('em'))};
      if (small) { item.small = text(small); item.name = item.name.slice(0, -item.small.length).trim(); }
      await press(b);
      item.title = text(document.querySelector('#page h1')); item.sub = text(document.querySelector('#page .sub')); item.rows = await everything();
      out.groups[group].items.push(item);
    }
    await press([...nav('button')].find(b => b.dataset.src === '*'));
    out.all = await everything();
    return out;
  }

  const does = {
    outline,
    history: () => press(document.querySelector('[data-mode=log]')),
    active: () => press(document.querySelector('[data-mode=live]')),
    internal: () => press(document.getElementById('internal')),
    lang: () => press(document.getElementById('lang')),
    chip: name => press([...document.querySelectorAll('#chips .chip')].find(c => text(c).startsWith(name))),
    open: async () => { for (const b of [...document.querySelectorAll('[data-open]:not(.open)')]) await press(document.querySelector(`[data-open="${CSS.escape(b.dataset.open)}"]`)); return rows(); },
    all: async () => { await press([...nav('button')].find(b => b.dataset.src === '*')); return everything(); },
    filter: async words => { const q = document.getElementById('q'); q.value = words; q.dispatchEvent(new Event('input')); await wait(20); return rows(); },
    forget: () => { forget(); paint(); return [...sources.values()].reduce((n, s) => n + s.dests.size + s.asked.size, 0); },
    text: () => text(document.getElementById('page')),
    ran: () => window.ran || false,
  };
  const {streams, steps} = await (await fetch('steps')).json(), results = [];
  while (hellos < streams || Date.now() - last < 400) await wait(50);
  await wait(300);
  for (const [what, ...args] of steps) results.push(await does[what](...args) ?? null);
  await fetch('result', {method: 'POST', body: JSON.stringify(results)});
})().catch(e => fetch('result', {method: 'POST', body: JSON.stringify({error: String(e.stack || e)})}));
