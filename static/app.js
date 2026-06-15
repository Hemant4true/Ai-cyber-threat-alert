// --- GLOBAL STATE ---
const FLASK_URL = "";
let loopId = null;
let lastFeedCount = 0;
let lastThreatCount = 0;

const $ = id => document.getElementById(id);
const getTime = () => {
  const d = new Date();
  return `${d.getHours().toString().padStart(2,'0')}:${d.getMinutes().toString().padStart(2,'0')}:${d.getSeconds().toString().padStart(2,'0')}.${d.getMilliseconds().toString().padStart(3,'0')}`;
};

// --- SPA NAVIGATION ---
document.querySelectorAll('.nav-link').forEach(link => {
  link.addEventListener('click', (e) => {
    // Reset all tabs
    document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
    document.querySelectorAll('.page-view').forEach(v => v.classList.remove('active'));
    
    // Activate target
    e.target.classList.add('active');
    const targetId = e.target.getAttribute('data-target');
    $(targetId).classList.add('active');
  });
});

// --- CHART INITIALIZATION ---
const ctx = document.getElementById('trafficGraph').getContext('2d');
const trafficChart = new Chart(ctx, {
    type: 'line',
    data: {
        datasets: [{
            label: 'Network Traffic',
            data: [],
            borderColor: '#10B981',
            backgroundColor: 'rgba(16, 185, 129, 0.1)',
            borderWidth: 2,
            tension: 0.4,
            fill: true,
            pointRadius: 0
        }, {
            label: 'Detected Threats',
            data: [],
            borderColor: '#EF4444',
            backgroundColor: 'rgba(239, 68, 68, 0.2)',
            borderWidth: 2,
            tension: 0.4,
            fill: true,
            pointRadius: 0
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
            y: { 
                beginAtZero: true,
                grid: { color: 'rgba(255,255,255,0.05)', borderDash: [4, 4] }, 
                ticks: { color: '#71717A', font: {family: "'IBM Plex Mono', monospace"} } 
            },
            x: { 
                type: 'realtime',
                realtime: {
                    delay: 2000,
                    duration: 20000,
                    refresh: 1000
                },
                grid: { display: false },
                ticks: { display: false }
            }
        },
        plugins: {
            legend: {
                labels: { color: '#A1A1AA', font: {family: "'IBM Plex Mono', monospace", size: 10}, boxWidth: 10 }
            }
        }
    }
});

// --- FEATURE 6: ENHANCED ALERT SYSTEM ---
let soundEnabled = true;
if($('sound-toggle')) {
    $('sound-toggle').addEventListener('change', e => {
        soundEnabled = e.target.checked;
    });
}
let lastAlertTime = 0;

function canTriggerAlert() {
    const now = Date.now();
    if (now - lastAlertTime > 3000) {
        lastAlertTime = now;
        return true;
    }
    return false;
}

function playBeep() {
    try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.type = 'sine';
        osc.frequency.setValueAtTime(880, ctx.currentTime);
        gain.gain.setValueAtTime(0.3, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.00001, ctx.currentTime + 0.3);
        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + 0.3);
    } catch(err) { console.error(err); }
}

let bannerTimeout = null;
function showVisualAlert(type, confidence) {
    const banner = $('alert-banner');
    banner.innerText = `⚠️ CRITICAL THREAT DETECTED | ${type} | ${confidence}%`;
    banner.classList.add('show');
    document.body.classList.add('flash-danger');
    
    if(bannerTimeout) clearTimeout(bannerTimeout);
    bannerTimeout = setTimeout(() => {
        banner.classList.remove('show');
        document.body.classList.remove('flash-danger');
    }, 4000);
}

function triggerAlert(confidence, type) {
    if (confidence > 85 && canTriggerAlert()) {
        showVisualAlert(type, confidence);
        if (soundEnabled) {
            playBeep();
        }
    }
}

// --- DATA POLLING ---
function initStream() {
  const source = new EventSource('/stream');

  source.onmessage = function(e) {
    try {
      let data = JSON.parse(e.data);
      let st = data.stats;
      let feed = data.feed;
      
      // Status Tag Update
      if($('backend-status')) {
        $('backend-status').textContent = `System Synced (${st.packets} tx)`;
        $('backend-status').className = 'api-status';
      }
      
      // Feature 7: System Status Update
      if(data.status) {
          const updateDot = (id, active) => {
              if(!$(id)) return;
              $(id).className = active ? 'api-status' : 'api-status offline';
          };
          updateDot('stat-sniffer', data.status.sniffer);
          updateDot('stat-model', data.status.model);
          updateDot('stat-db', data.status.db);
      }
      
      // Feature 1: AI Insight Parse
      if(data.insight && $('ai-insight')) {
          $('ai-insight').innerText = data.insight;
      }
      
      // Feature 2: Threat Timeline
      if (data.timeline && $('timeline-container')) {
          const tlContainer = $('timeline-container');
          tlContainer.innerHTML = '';
          data.timeline.forEach(tlItem => {
              const el = document.createElement('div');
              el.className = 'feed-item';
              el.innerHTML = `
                <div class="feed-meta"><span>THREAT DETECTED</span> <span style="color:var(--danger)">PORT: ${tlItem.port || 'N/A'}</span></div>
                <div class="feed-body">
                  <span class="feed-label c-danger">${tlItem.threat_type}</span>
                  <span class="feed-conf">${tlItem.confidence}%</span>
                </div>`;
              tlContainer.appendChild(el);
          });
          if(data.timeline.length === 0) {
              tlContainer.innerHTML = '<span style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-dim);">No threats logged.</span>';
          }
      }
      
      // Feature 3: Explainability Array
      if ($('explain-list')) {
          const explList = $('explain-list');
          // Find the most recent threat in the feed
          const latestThreat = feed.find(item => item.is_threat && item.reasons && item.reasons.length > 0);
          if (latestThreat) {
              explList.innerHTML = `<li style="color:var(--danger); margin-bottom:0.5rem; font-weight:500;">▸ ${latestThreat.threat_type} (${latestThreat.confidence}%)</li>` +
                  latestThreat.reasons.map(r => `<li>• ${r}</li>`).join('');
          } else if (feed.length > 0) {
              explList.innerHTML = '<li>• No threats detected yet — monitoring packet structures...</li>';
          }
      }
      
      // Core Metrics Update
      $('val-packets').innerText = st.packets.toLocaleString();
      $('val-threats').innerText = st.threats.toLocaleString();
      $('val-anom').innerText = st.zeroday.toLocaleString();
      
      let ratio = st.packets > 0 ? ((st.threats / st.packets)*100) : 0;
      let ratioEl = $('val-ratio');
      ratioEl.innerText = ratio.toFixed(1)+'%';
      if(ratio > 10) { ratioEl.className = 'metric-val m-danger'; } 
      else if(ratio > 2) { ratioEl.className = 'metric-val m-warn'; }
      else { ratioEl.className = 'metric-val m-safe'; }
      
      // Distribution Math
      const maxVal = Math.max(st.packets, 1);
      const mapping = [
        {id:'norm', v:st.normal}, {id:'ddos', v:st.ddos}, 
        {id:'brute', v:st.brute}, {id:'zero', v:st.zeroday}, {id:'port', v:st.portscan}
      ];
      mapping.forEach(m => {
        $(`d-num-${m.id}`).innerText = m.v.toLocaleString();
        $(`d-bar-${m.id}`).style.width = `${(m.v / maxVal) * 100}%`;
      });
      
      // Update Graph Rate
      let trafficRate = Math.max(0, st.packets - lastFeedCount);
      let threatRate = Math.max(0, st.threats - lastThreatCount);
      if(st.packets < lastFeedCount) { trafficRate = 0; threatRate = 0; } // Handle reset
      
      const now = Date.now();
      trafficChart.data.datasets[0].data.push({ x: now, y: trafficRate });
      trafficChart.data.datasets[1].data.push({ x: now, y: threatRate });
      trafficChart.update('quiet');

      // Stream & Database Log
      const streamList = $('feed-container');
      const dbTable = $('db-body');
      
      if(st.packets < lastFeedCount) { 
          streamList.innerHTML = ''; 
          dbTable.innerHTML = ''; 
      }
      
      if(feed.length > 0 && st.packets > lastFeedCount) {
          if(streamList.innerText.includes("Awaiting")) streamList.innerHTML = '';
          if(dbTable.innerText.includes("Awaiting")) dbTable.innerHTML = '';
          
          let newItems = st.packets - lastFeedCount;
          if(newItems > 50) newItems = 50; // Cap visual flooding
          
          const timestamp = getTime();
          
          for(let i = newItems - 1; i >= 0; i--) {
              let item = feed[i];
              
              let tName = item.threat_type || 'Normal';
              
              if(item.is_threat) {
                  triggerAlert(item.confidence, tName);
              }
              let labelCls = "c-safe";
              let isAnom = tName.includes('Zero-Day');
              if(isAnom) labelCls = "c-anomaly";
              else if(item.is_threat) labelCls = "c-danger";
              
              // 1. UPDATE STREAM PANEL (Live Feed)
              const el = document.createElement('div');
              el.className = 'feed-item';
              el.innerHTML = `
                <div class="feed-meta"><span>${timestamp}</span> <span>PORT: ${item.port || 'N/A'}</span></div>
                <div class="feed-body">
                  <span class="feed-label ${labelCls}">${tName}</span>
                  <span class="feed-conf">${item.confidence}%</span>
                </div>`;
              streamList.insertBefore(el, streamList.firstChild);
              if(streamList.children.length > 30) streamList.removeChild(streamList.lastChild);
              
              // 2. UPDATE DATABASE PANEL (Table)
              const tr = document.createElement('tr');
              const tcpUdp = item.port ? ((item.port===80||item.port===443)?'TCP':'UDP') : 'RAW';
              tr.innerHTML = `
                <td>${timestamp}</td>
                <td>${tcpUdp}</td>
                <td style="color: var(--info);">${item.port || 'N/A'}</td>
              <td>${item.duration ? item.duration.toFixed(3) : '0.000'}</td>
              <td>${item.fwd_bytes_sec || 'N/A'}</td>
              <td class="${labelCls}">${tName}</td>
              <td>
                 <div style="display:flex; align-items:center; gap:8px;">
                    <span style="font-family:var(--font-mono); width:35px;">${item.confidence}%</span>
                    <div style="width:50px; height:4px; background:var(--border); border-radius:2px; overflow:hidden;">
                       <div class="${item.confidence > 80 ? 'bg-danger' : (item.confidence > 50 ? 'bg-warn' : 'bg-safe')}" style="width:${item.confidence}%; height:100%;"></div>
                    </div>
                 </div>
              </td>
            `;
              dbTable.insertBefore(tr, dbTable.firstChild);
              if(dbTable.children.length > 1000) dbTable.removeChild(dbTable.lastChild);
          }
      }
      lastFeedCount = st.packets;
      lastThreatCount = st.threats;

    } catch(e) {
      console.error(e);
    }
  };

  source.onerror = function() {
    $('backend-status').textContent = `Node Disconnected`;
    $('backend-status').className = 'api-status offline';
  };
}

let evtSource = null;

// Initialization
$('auto-sim').addEventListener('change', e => {
  if (e.target.checked) {
      if(!evtSource) initStream();
  } else {
      if(evtSource) { evtSource.close(); evtSource = null; }
  }
});

// Start Stream Immediately
initStream();

// --- FEATURE 5: DEMO MODE TOGGLE ---
if($('demo-mode-toggle')) {
    $('demo-mode-toggle').addEventListener('change', async e => {
        try {
            await fetch('/api/toggle-demo', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({active: e.target.checked})
            });
        } catch(err) { console.error(err); }
    });
}


// --- PROFILE WIDGET ---
(async function initProfile() {
  const toggle = document.getElementById('profile-toggle');
  const dropdown = document.getElementById('profile-dropdown');
  
  if (!toggle || !dropdown) return;

  // Toggle dropdown
  toggle.addEventListener('click', (e) => {
    e.stopPropagation();
    const isOpen = dropdown.classList.contains('open');
    dropdown.classList.toggle('open');
    toggle.classList.toggle('active');
  });

  // Close on outside click
  document.addEventListener('click', (e) => {
    if (!dropdown.contains(e.target) && !toggle.contains(e.target)) {
      dropdown.classList.remove('open');
      toggle.classList.remove('active');
    }
  });

  // Fetch user data from /api/me
  try {
    const res = await fetch('/api/me', { credentials: 'same-origin' });
    if (res.ok) {
      const user = await res.json();
      document.getElementById('profile-name').textContent = user.username;
      document.getElementById('profile-role').textContent = user.role;
      document.getElementById('profile-email').textContent = user.email;
      document.getElementById('profile-role-detail').textContent = user.role;
      document.getElementById('profile-since').textContent = user.created_at;
    }
  } catch (e) {
    document.getElementById('profile-name').textContent = 'Unknown';
  }
})();
