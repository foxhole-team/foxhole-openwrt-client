'use strict';
'require baseclass';

return baseclass.extend({
  mount: function(label) {
    if (!document.getElementById('foxhole-loading-style')) {
      document.head.appendChild(E('link',{id:'foxhole-loading-style',rel:'stylesheet',
        href:L.resource('foxhole/loading.css')+'?v=1.1.0-r1-ui35'}));
    }
    const pending=document.querySelector('#view > .spinning');
    if (pending) {
      pending.classList.replace('spinning','foxhole-loading');
      pending.setAttribute('role','status');
      if (label) pending.textContent = label;
    }
  }
});
