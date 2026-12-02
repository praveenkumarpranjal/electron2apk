function installE2aTouch(flags, post) {
  let panel;
  let pill;
  let sheet;
  let lastExit = 0;
  let lastHold = 0;

  function button(label, action) {
    const element = document.createElement('button');
    element.type = 'button';
    element.textContent = label;
    element.addEventListener('click', action);
    return element;
  }

  function setup() {
    if (panel || !(flags.menus || flags.shortcuts || flags.back)) return;
    const host = document.createElement('div');
    host.id = 'e2a-touch-controls';
    const shadow = host.attachShadow({mode: 'open'});
    const style = document.createElement('style');
    style.textContent = ':host{position:fixed;z-index:2147483647;pointer-events:none;inset:0}' +
      '.controls{position:absolute;bottom:calc(12px + env(safe-area-inset-bottom));left:12px;right:12px;display:flex;gap:8px;justify-content:flex-end}' +
      'button,.sheet,.commands,.notice{pointer-events:auto;font:inherit}' +
      'button{border:1px solid #657185;background:#1c2639;color:#fff;border-radius:12px;padding:.65rem .85rem}' +
      'button:disabled{opacity:.5}button:focus-visible{outline:2px solid #85d5ff}' +
      '.commands{display:flex;overflow-x:auto;gap:.5rem;padding:2px;scroll-snap-type:x proximity}' +
      '.commands button{flex:none;scroll-snap-align:start}.sheet{position:absolute;left:0;right:0;bottom:0;max-height:70vh;overflow:auto;padding:1rem 1rem calc(1rem + env(safe-area-inset-bottom));background:#111a2d;color:#fff;border-radius:16px 16px 0 0}' +
      '.sheet button{display:block;width:100%;text-align:left;margin:.3rem 0}.sheet details{padding:.45rem}.notice{position:absolute;bottom:72px;right:12px;padding:.7rem;background:#111a2d;color:#fff;border-radius:10px}[hidden]{display:none!important}';
    panel = document.createElement('div');
    panel.className = 'controls';
    pill = document.createElement('div');
    pill.className = 'commands';
    pill.setAttribute('aria-label', 'Keyboard commands');
    sheet = document.createElement('section');
    sheet.className = 'sheet';
    sheet.setAttribute('role', 'dialog');
    sheet.setAttribute('aria-label', 'Application menu');
    sheet.hidden = true;
    panel.append(pill);
    shadow.append(style, panel, sheet);
    (document.documentElement || document).append(host);
  }

  function addItems(container, items) {
    for (const item of items) {
      if (item.type === 'separator') {
        container.append(document.createElement('hr'));
      } else if (item.submenu && item.submenu.length) {
        const detail = document.createElement('details');
        const title = document.createElement('summary');
        title.textContent = item.label;
        detail.append(title);
        if (item.enabled) addItems(detail, item.submenu);
        container.append(detail);
      } else {
        const label = (item.checked ? '✓ ' : '') + item.label +
          (item.accelerator ? '  ' + item.accelerator : '');
        const row = button(label, () => {
          sheet.hidden = true;
          post({type:'touchSelect', id:item.id});
          if (!item.clickable && item.accelerator) dispatchKey(item.accelerator);
        });
        row.disabled = !item.enabled;
        if (item.type === 'checkbox' || item.type === 'radio') row.setAttribute('aria-pressed', String(item.checked));
        container.append(row);
      }
    }
  }

  function dispatchKey(accelerator) {
    const parts = accelerator.split('+');
    const key = parts.pop();
    const target = document.activeElement || document;
    target.dispatchEvent(new KeyboardEvent('keydown', {
      key, bubbles:true, cancelable:true, ctrlKey:parts.includes('Ctrl'),
      altKey:parts.includes('Alt'), shiftKey:parts.includes('Shift'), metaKey:parts.includes('Meta'),
    }));
  }

  function commandsFrom(items, commands) {
    for (const item of items) {
      if (!item.enabled) continue;
      if (item.accelerator && !commands.some(command => command.accelerator === item.accelerator)) commands.push(item);
      if (item.submenu) commandsFrom(item.submenu, commands);
    }
  }

  function menu(packet) {
    setup();
    if (!panel) return;
    const [items, registered, popup] = packet.args;
    for (const old of panel.querySelectorAll('button[data-menu]')) old.remove();
    if (flags.menus && items.length) {
      const open = button('Menu', () => { sheet.hidden = false; });
      open.dataset.menu = 'true';
      panel.append(open);
      sheet.replaceChildren(button('Close menu', () => { sheet.hidden = true; }));
      addItems(sheet, items);
      if (popup) sheet.hidden = false;
    }
    pill.replaceChildren();
    if (flags.shortcuts) {
      const commands = registered.slice();
      commandsFrom(items, commands);
      for (const command of commands) {
        pill.append(button(command.accelerator, () => {
          if (command.clickable) post({type:'touchSelect', id:command.id});
          else dispatchKey(command.accelerator);
        }));
      }
    }
  }

  function back(packet) {
    if (!flags.back) return;
    setup();
    if (sheet && !sheet.hidden) { sheet.hidden = true; return; }
    const modals = [...document.querySelectorAll('[role="dialog"],[aria-modal="true"],dialog[open]')]
      .filter(el => !el.hidden && el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden');
    const modal = modals.map((el, index) => [el, Number(getComputedStyle(el).zIndex) || 0, index])
      .sort((a,b) => b[1] - a[1] || b[2] - a[2])[0]?.[0];
    if (modal) {
      if (modal.dispatchEvent(new Event('cancel', {cancelable:true}))) {
        if (typeof modal.close === 'function') modal.close();
        else modal.hidden = true;
      }
      return;
    }
    if (packet.canGoBack) { history.back(); return; }
    const now = performance.now();
    if (lastExit && now - lastExit < 1500) { post({type:'touchExit'}); return; }
    lastExit = now;
    const tip = document.createElement('div');
    tip.className = 'notice';
    tip.setAttribute('role','status');
    tip.textContent = 'Press Back again to exit';
    panel.append(tip);
    setTimeout(() => tip.remove(), 1500);
  }

  if (flags.gestures) {
    let pending;
    function clear() {
      if (pending) clearTimeout(pending.timer);
      pending = undefined;
    }
    document.addEventListener('pointerdown', (event) => {
      clear();
      if (!event.isPrimary || event.pointerType !== 'touch'
          || !event.target.closest || event.target.closest('[data-e2a-native-touch],button,input,textarea,select,a,[contenteditable]')) return;
      const {target, pointerId, clientX, clientY} = event;
      const timer = setTimeout(() => {
        pending = undefined;
        if (!target.isConnected) return;
        lastHold = performance.now();
        target.dispatchEvent(new MouseEvent('contextmenu', {bubbles:true,cancelable:true,clientX,clientY,button:2}));
        post({type:'e2a.haptic'});
      }, 450);
      pending = {pointerId, clientX, clientY, timer};
    }, {passive:true});
    document.addEventListener('pointermove', (event) => {
      if (pending && pending.pointerId === event.pointerId &&
          Math.hypot(event.clientX - pending.clientX, event.clientY - pending.clientY) > 12) clear();
    }, {passive:true});
    for (const name of ['pointerup','pointercancel','scroll']) document.addEventListener(name, clear, {capture:true,passive:true});
    document.addEventListener('contextmenu', (event) => {
      clear();
      if (event.isTrusted && lastHold && performance.now() - lastHold < 500) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, true);
  }

  return (packet) => {
    if (packet.type === 'touchMenu') menu(packet);
    if (packet.type === 'touchBack') back(packet);
  };
}
