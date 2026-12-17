// PilotZero • MIT • Copyright (c) 2026 Kalash Pandey
(function () {
  'use strict';
  // Everything in this function travels with the export. No network or storage.
  function runTour(flow) {
    'use strict';
    const steps = flow.steps;
    let host, dialog, card, ring, previous, index = 0, status, anchor, frame;
    const mint = '#82f4c8', muted = '#c0cfdf';
    function element(parent, tag, content, rules) {
      const node = document.createElement(tag);
      if (content != null) node.textContent = content;
      Object.assign(node.style, rules);
      parent.append(node);
      return node;
    }
    function inspect(target) {
      const nodes = document.querySelectorAll('[data-pilot-id="' + CSS.escape(target) + '"]');
      const node = nodes[0];
      if (!node) return {status:'missing', matches:0};
      if (nodes.length > 1) return {status:'duplicate', matches:nodes.length};
      const rect = node.getBoundingClientRect();
      const hidden = rect.width <= 0 || rect.height <= 0 ||
        (node.checkVisibility ? !node.checkVisibility({checkOpacity:true, checkVisibilityCSS:true, contentVisibilityAuto:true})
          : getComputedStyle(node).visibility !== 'visible' || getComputedStyle(node).opacity === '0');
      return {status:hidden ? 'hidden' : 'ready', matches:1, node};
    }
    function check() {
      return steps.map(({target}, i) => {
        const {status, matches} = inspect(target);
        return {step:i+1, target, status, matches};
      });
    }
    function signal(action) {
      document.dispatchEvent(new CustomEvent('pilotzero', {
        detail: {action, step:index+1, total:steps.length, status}
      }));
    }
    function layout() {
      if (!host) return;
      const w = dialog.clientWidth, h = dialog.clientHeight;
      const {width, height} = card.getBoundingClientRect();
      let x = (w-width)/2, y = (h-height)/2;
      const rect = anchor?.getBoundingClientRect();
      if (rect && rect.width && rect.height) {
        const {left, right, top, bottom} = rect;
        Object.assign(ring.style, {display:'block', left:(left-5)+'px', top:(top-5)+'px',
          width:(rect.width+10)+'px', height:(rect.height+10)+'px'});
        if (bottom + 20 + height <= h-12 || top - 20 - height >= 12) {
          y = bottom + 20 + height <= h-12 ? bottom+20 : top-height-20;
          x = (left+right-width)/2;
        } else if (right+20+width <= w-12 || left-20-width >= 12) {
          x = right+20+width <= w-12 ? right+20 : left-width-20;
          y = (top+bottom-height)/2;
        } else {
          y = top > h-bottom ? 12 : h-height-12;
        }
      } else {
        ring.style.display = 'none';
      }
      card.style.left = Math.max(12, Math.min(x, w-width-12))+'px';
      card.style.top = Math.max(12, Math.min(y, h-height-12))+'px';
    }
    function queueLayout() {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(layout);
    }
    function button(parent, label, onClick, primary = false) {
      const b = element(parent, 'button', label, {
        border:primary ? '1px solid transparent' : '1px solid #43526a',
        color:primary ? '#0a2431' : '#fff', background:primary ? mint : '#21334c',
        padding:'9px 14px', borderRadius:'10px', cursor:'pointer', font:'inherit',
        fontWeight:'650', minHeight:'40px', outlineOffset:'3px'
      });
      b.type = 'button';
      b.addEventListener('click', onClick);
      return b;
    }
    let poll
    function cancelWait() {
      clearTimeout(poll)
      poll = undefined
    }
    function show(i, settled = false) {
      cancelWait()
      index = i;
      const {target, title, body} = steps[index];
      const last = i === steps.length-1;
      const result = inspect(target);
      status = result.status;
      const seconds = steps[i].waitSeconds || 0;
      const waiting = !settled && Number.isInteger(seconds) && seconds > 0 && seconds <= 10 &&
        (status === 'missing' || status === 'hidden');
      anchor = status === 'ready' ? result.node : null;
      anchor?.scrollIntoView({block:'center', inline:'nearest', behavior:'instant'});
      card.replaceChildren();
      const row = {display:'flex', alignItems:'center', gap:'8px', flexWrap:'wrap'};
      const header = element(card, 'div', null, {...row, flexWrap:'nowrap'});
      element(header, 'div', flow.name, {flex:'1', fontWeight:'650', color:mint, fontSize:'14px'});
      element(header, 'span', (i+1)+' / '+steps.length, {color:muted, fontSize:'13px', whiteSpace:'nowrap'});
      const exit = button(header, '×', stop);
      exit.setAttribute('aria-label','Exit tour');
      Object.assign(exit.style, {fontSize:'22px', background:'none', border:'none', padding:'0 8px'});
      const track = element(card, 'div', null, {height:'4px', borderRadius:'2px', background:'#394861', margin:'8px 0 20px'});
      element(track, 'div', null, {height:'100%', background:mint, borderRadius:'2px', width:((i+1)*100/steps.length)+'%'});
      const heading = element(card, 'h2', title, {fontSize:'23px', lineHeight:'1.22', margin:'0 0 10px', letterSpacing:'-.4px', outline:'none'});
      heading.tabIndex = -1;
      heading.id = 'pilot-title';
      heading.setAttribute('aria-describedby', 'pilot-copy');
      const description = element(card, 'div', body, {color:muted, whiteSpace:'pre-wrap'});
      description.id = 'pilot-copy';
      if (waiting) {
        const notice = element(description, 'div', null, {background:'#1a4050', color:mint, marginTop:'16px', padding:'12px', borderRadius:'8px', fontSize:'14px'});
        element(notice, 'strong', 'Waiting for target · '+target, {display:'block'});
        element(notice, 'span', 'Checking for up to '+seconds+' second'+(seconds === 1 ? '' : 's')+'.', {});
      } else if (!anchor) {
        const issue = {missing:'Missing target', duplicate:'Duplicate target', hidden:'Hidden target'}[status];
        const fix = {missing:'Add this ID to one page element.', duplicate:'Keep this ID on just one element.',
          hidden:'Make the element visible and give it a size.'}[status];
        const notice = element(description, 'div', null, {background:'#3e322b', color:'#ffe5b6', marginTop:'16px', padding:'12px', borderRadius:'8px', fontSize:'14px'});
        element(notice, 'strong', issue+' · '+target, {display:'block'});
        element(notice, 'span', fix+(last ? ' Retry or exit the tour.' : ' Retry, skip this step or exit the tour.'), {});
      }
      const actions = element(card, 'div', null, {...row, marginTop:'24px'});
      if (i > 0) button(actions, 'Back', () => show(i-1));
      if (!anchor && !waiting) button(actions, 'Retry', () => show(i));
      const next = button(actions, anchor ? (last ? 'Finish' : 'Next →') : (last ? 'Exit' : 'Skip step'), advance, true);
      next.style.marginLeft = 'auto';
      card.scrollTop = 0;
      layout();
      heading.focus({preventScroll:true});
      if (!waiting) {
        signal('step');
        return;
      }
      // Only the current step may change the card. Navigation cancels its pending check.
      const until = performance.now() + seconds * 1000;
      function recheck() {
        if (!host || index !== i) return;
        const current = inspect(target).status;
        const left = until - performance.now();
        if (current === 'ready' || current === 'duplicate' || left <= 0) {
          show(i, true);
          return;
        }
        poll = setTimeout(recheck, Math.min(100, Math.ceil(left)));
      }
      poll = setTimeout(recheck, 100);
      signal('wait');
    }
    function advance() {
      if (index < steps.length-1) show(index+1);
      else close(anchor ? 'finish' : 'exit');
    }
    function close(action) {
      cancelWait();
      document.removeEventListener('DOMContentLoaded', start);
      if (!host) return;
      window.removeEventListener('resize', queueLayout);
      window.removeEventListener('scroll', queueLayout, true);
      cancelAnimationFrame(frame);
      dialog.close();
      host.remove();
      host = dialog = card = ring = anchor = null;
      previous?.focus?.({preventScroll:true});
      previous = null;
      signal(action);
    }
    function stop() { close('exit'); }
    function start() {
      if (!document.body) return;
      document.removeEventListener('DOMContentLoaded', start);
      if (host) stop();
      previous = document.activeElement;
      host = element(document.body, 'div', null, {all:'initial'});
      const root = host.attachShadow({mode:'open'});
      dialog = element(root, 'dialog', null, {
        position:'fixed', inset:'0', margin:'0', padding:'0', border:'0', width:'100%', height:'100%',
        maxWidth:'none', maxHeight:'none', overflow:'hidden', background:'transparent',
        color:'#fff', font:'15px/1.55 system-ui, sans-serif', colorScheme:'dark'
      });
      dialog.setAttribute('aria-labelledby','pilot-title');
      dialog.setAttribute('aria-describedby','pilot-copy');
      ring = element(dialog, 'div', null, {position:'absolute', pointerEvents:'none', display:'none',
        boxSizing:'border-box', border:'3px solid '+mint, borderRadius:'11px', boxShadow:'0 0 0 300vmax rgba(5,14,30,.45)'});
      card = element(dialog, 'section', null, {
        position:'absolute', width:'min(384px, 100% - 24px)', maxHeight:'calc(100% - 24px)', overflowY:'auto',
        boxSizing:'border-box', background:'#102038', padding:'16px 22px 22px', border:'1px solid #40566f',
        borderRadius:'20px', boxShadow:'0 16px 56px #05122955', overflowWrap:'anywhere'
      });
      dialog.addEventListener('cancel', e => { e.preventDefault(); stop(); });
      dialog.addEventListener('keydown', e => {
        if (e.altKey || e.metaKey || e.ctrlKey || e.shiftKey) return;
        if (e.key === 'ArrowLeft' && index > 0) { e.preventDefault(); show(index-1); }
        if (e.key === 'ArrowRight') { e.preventDefault(); advance(); }
      });
      window.addEventListener('resize', queueLayout);
      window.addEventListener('scroll', queueLayout, true);
      dialog.showModal();
      index = 0;
      status = inspect(steps[0].target).status;
      signal('start');
      if (host) show(0);
    }
    window.PilotZero = {start, check, stop};
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, {once:true});
    else start();
  }
  const license = '/* PilotZero\nMIT License\n\nCopyright (c) 2026 Kalash Pandey\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the "Software"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n*/\n';
  globalThis.PilotExport = function (flow) {
    const data = JSON.stringify({name:flow.name, steps:flow.steps.map(({target,title,body,waitSeconds}) => ({target,title,body,waitSeconds}))})
      .replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
    // A UTF-8 signature preserves multilingual text on pages without a declared charset.
    return '\uFEFF' + license + ';(' + runTour.toString() + ')(' + data + ');\n';
  };
})();
