/* Appended to the page by check.py: presses its buttons and reads back what stands there. */
(async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const text = el => el ? el.innerText.replace(/\s+/g, ' ').trim() : '';
  const press = async el => { el.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true, button: 0})); await wait(20); };
  const all = (q, el = document) => [...el.querySelectorAll(q)];
  const button = (q, words) => all(q).find(b => text(b).startsWith(words));
  let last = 0, hellos = 0;
  es.addEventListener('message', m => { last = Date.now(); hellos += JSON.parse(m.data).t === 'hello'; });

  /* each row by the names of its columns; the second line of a cell is under the name with _ */
  function table() {
    const names = all('th button').map(b => b.dataset.sort);
    return all('tbody tr').map(tr => {
      const row = {};
      all('td', tr).forEach((td, i) => {
        const p = td.querySelector('.p'), q = td.querySelector('.q');
        row[names[i]] = text(p) || text(td.querySelector('.route')) || text(td); if (q) row[names[i] + '_'] = text(q);
      });
      return row;
    });
  }
  async function everything() {
    while (document.getElementById('more')) await press(document.getElementById('more'));
    return table();
  }
  function rail() {
    return all('#nav button:not(.fold)').map(b => {
      const small = text(b.querySelector('small')), name = text(b.querySelector('span'));
      return {name: small ? name.slice(0, -small.length).trim() : name, small, count: +text(b.querySelector('em')) || 0, proc: b.classList.contains('proc'), on: b.classList.contains('on')};
    });
  }
  const does = {
    tab: async name => { await press(document.querySelector(`[data-tab=${name}]`)); return everything(); },
    tabs: () => Object.fromEntries(all('#tabs button').map(b => [b.dataset.tab, +text(b.querySelector('b'))])),
    rail,
    fold: async what => { await press(document.querySelector(`[data-fold=${what}]`)); return rail(); },
    source: async (name, proc) => { await press(button(proc ? '#nav .proc' : '#nav button:not(.proc)', name)); return everything(); },
    sort: async by => { await press(document.querySelector(`[data-sort=${by}]`)); return table(); },
    press: async (column, words) => { await press(all('tbody button').find(b => text(b) === words && b.matches({source: '.p', out: '.route', rule: '.rule'}[column]))); return everything(); },
    picked: () => all('#picked button').map(text),
    drop: async words => { await press(button('#picked button', words)); return everything(); },
    lost: () => text(document.querySelector('.lost')),
    internal: async () => { await press(document.getElementById('internal')); return everything(); },
    pause: () => press(document.getElementById('pause')),
    lang: () => press(document.getElementById('lang')),
    filter: async words => { const q = document.getElementById('q'); q.value = words; q.dispatchEvent(new Event('input')); await wait(20); return everything(); },
    forget: () => { forget(); paint(); },
    /* what of the head, the outbounds, the numbers and the times reaches out of its cell, or has text that reaches out of it */
    cut: () => all('th button, td .route, td .num, td .time').filter(el => {
      const a = el.getBoundingClientRect(), b = el.closest('th, td').getBoundingClientRect();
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
