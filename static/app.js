(function(){
  const statusEl = document.getElementById('status');
  const connList = document.getElementById('connList');
  const dnsList  = document.getElementById('dnsList');
  const infoList = document.getElementById('infoList');
  const connCount = document.getElementById('connCount');
  const dnsCount  = document.getElementById('dnsCount');

  let connSeen = 0;
  let dnsSeen = 0;

  function addItem(ul, text, cls) {
    const li = document.createElement('li');
    li.textContent = text;
    if (cls) li.className = cls;
    ul.prepend(li);
    // Keep last 50
    while (ul.children.length > 50) ul.removeChild(ul.lastChild);
  }

  function fmtTs(ts){
    const d = new Date(ts*1000);
    return d.toLocaleTimeString();
  }

  function connect(){
    const protocol = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(protocol + '://' + location.host + '/ws');

    ws.onopen = () => { statusEl.textContent = 'Connected'; };
    ws.onclose = () => { statusEl.textContent = 'Disconnected — retrying…'; setTimeout(connect, 1000); };
    ws.onerror = () => { statusEl.textContent = 'Error — retrying…'; ws.close(); };

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'new_connection') {
          connSeen += 1;
          connCount.textContent = connSeen;
          const tag = msg.anomaly ? (' [' + msg.anomaly + ']') : '';
          addItem(connList, `[${fmtTs(msg.ts)}] ${msg.process} (pid ${msg.pid}) → ${msg.raddr}${tag}`,
                  msg.anomaly ? 'warn' : '');
        } else if (msg.type === 'dns_query') {
          dnsSeen += 1;
          dnsCount.textContent = dnsSeen;
          addItem(dnsList, `[${fmtTs(msg.ts)}] ${msg.qname}`);
        } else if (msg.type === 'info') {
          addItem(infoList, `[${fmtTs(msg.ts)}] ${msg.component}: ${msg.msg}`);
        } else if (msg.type === 'error') {
          addItem(infoList, `[${fmtTs(msg.ts)}] ERROR in ${msg.component}: ${msg.error}`, 'error');
        } else if (msg.type === 'hello') {
          addItem(infoList, `[${fmtTs(msg.ts)}] ${msg.msg}`);
        }
      } catch (e) {
        addItem(infoList, 'Bad message: ' + e, 'error');
      }
    };
  }

  connect();
})();