// Meraki Cloud Mock frontend — Alpine.js
'use strict';

document.addEventListener('alpine:init', () => {
  Alpine.data('app', () => ({
    /* ---------- state ---------- */
    tab: 'overview',
    devs: [],
    activeDevice: '',           // '' = Default config, mac = specific device
    devFilter: '',

    schema: null,
    cfg: {},
    overrides: '',
    append: '',
    previewText: '',
    cfgOvrText: '',
    cfgStatus: '',
    cfgWarnings: [],
    configDirty: false,
    previewDirty: false,
    configScope: null,
    configRequestId: 0,
    deviceVersion: 0,
    vaps: [],
    vapRadios: {},

    overviewData: {total: 0, online: 0, connected: 0, registered: 0, lastFetch: 'never', clients: 0, apsWithClients: 0},
    serverInfo: null,

    ntStatus: null,
    ntStale: false,
    dpStatus: null,
    clients: [],
    wids: {rogue_aps: [], probing_devices: [], rogue_clients: []},
    radioStatus: [],
    health: {clients: [], alerts: [], clients_alerting: 0},
    rfEnv: [],
    ble: [],
    bleCols: [],
    uplinks: {},
    captures: [],
    lt: {tool: 'ping', running: false, hash: null, output: '', status: '',
         args: {target: '', count: '4', server: '', interface: 'wired0',
                port: '7752', duration: '3', parallel: '4',
                device: 'apr1v1', radios: '1', tx: false, expression: ''}},
    tunnelEvents: [],
    polling: false,
    refreshQueued: false,
    refreshDevicesQueued: false,
    refreshConfigQueued: false,

    msglog: {enabled: false, available: false, messages: []},
    msglogSel: 'false',
    msglogState: '',

    rawPath: '/click_read?handler=association_table/cur_assoc_list_xml',
    rawOut: '(no fetch yet)',
    rawBusy: false,

    syslogEvents: [],

    newMac: '',
    addDevStatus: '',
    expandedMacs: {},
    aliases: {},
    allowlists: {},

    /* ---------- computed ---------- */
    get filteredDevs() {
      const f = this.devFilter.trim().toLowerCase();
      const devs = this.asArray(this.devs);
      if (!f) return devs;
      return devs.filter(d =>
        (d.alias || '').toLowerCase().includes(f) ||
        d.mac.toLowerCase().includes(f) ||
        (d.ip || '').toLowerCase().includes(f)
      );
    },

    get activeDevObj() {
      if (!this.activeDevice) return null;
      return this.devs.find(d => d.mac === this.activeDevice) || null;
    },

    /* ---------- computed / display helpers ---------- */
    get certDisplay() {
      const v = this.cfg.inject_cert_cert || '';
      if (!v) return '';
      try { return atob(v); } catch (e) { return ''; }
    },
    set certDisplay(v) {
      if (!v || !v.trim()) {
        this.cfg.inject_cert_cert = '';
      } else {
        this.cfg.inject_cert_cert = btoa(v);
      }
    },

    /* ---------- init ---------- */
    init() {
      const hash = location.hash.replace(/^#\//, '');
      const valid = ['overview', 'devices', 'config', 'wireless', 'nextunnel', 'syslog'];
      if (valid.includes(hash)) this.tab = hash;
      this.activeDevice = '';
      this.queueRefresh(true, true);
      setInterval(() => this.poll(), 5000);
      window.addEventListener('hashchange', () => {
        this.setTab(location.hash.replace(/^#\//, ''));
      });
    },

    /* ---------- helpers ---------- */
    async fetchJson(url, opts = {}) {
      const r = await fetch(url, opts);
      if (r.status === 401) { location.href = '/login'; throw new Error('auth'); }
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    },

    async fetchText(url, opts = {}) {
      const r = await fetch(url, opts);
      if (r.status === 401) { location.href = '/login'; throw new Error('auth'); }
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.text();
    },

    scoped(name) {
      const m = this.activeDevice;
      return m ? '/api/devices/' + encodeURIComponent(m) + '/' + name : '/api/' + name;
    },

    cfgScoped(name, mac = this.activeDevice) {
      return mac ? '/api/devices/' + encodeURIComponent(mac) + '/config' + name : '/api/config' + name;
    },

    choiceValue(c) { return Array.isArray(c) ? c[0] : c; },
    choiceLabel(c) { return Array.isArray(c) ? c[1] : c; },
    asArray(value) { return Array.isArray(value) ? value : []; },
    normalizeEvents(value) {
      return this.asArray(value).map(e => ({
        time: e.time || e.ts || '',
        device: e.device || e.mac || '',
        source: e.source || e.src || '',
        message: e.message || e.msg || ''
      }));
    },

    /* ---------- device context ---------- */
    setDevice(mac) {
      if (this.activeDevice !== mac) {
        this.activeDevice = mac;
        this.deviceVersion += 1;
        this.configRequestId += 1;
        this.configScope = null;
      }
      this.queueRefresh(false, true);
    },

    /* ---------- tabs / refresh ---------- */
    setTab(name) {
      const valid = ['overview', 'devices', 'config', 'wireless', 'nextunnel', 'syslog'];
      if (!valid.includes(name)) name = 'overview';
      this.tab = name;
      if (name === 'config') {
        this.configRequestId += 1;
        this.configScope = null;
      }
      history.replaceState(null, '', '#/' + name);
      this.queueRefresh(false, true);
    },

    refreshTab() {
      if (this.tab === 'overview') return this.loadOverview();
      if (this.tab === 'devices') return;
      if (this.tab === 'config') return this.loadConfig();
      if (this.tab === 'wireless') return this.loadWireless();
      if (this.tab === 'nextunnel') return this.loadNextunnel();
      if (this.tab === 'syslog') return this.loadSyslog();
    },

    queueRefresh(includeDevices = false, includeConfig = false) {
      this.refreshQueued = true;
      this.refreshDevicesQueued ||= includeDevices;
      this.refreshConfigQueued ||= includeConfig;
      if (!this.polling) return this.drainRefreshQueue();
    },

    async drainRefreshQueue() {
      if (this.polling) return;
      this.polling = true;
      try {
        while (this.refreshQueued) {
          const includeDevices = this.refreshDevicesQueued;
          const includeConfig = this.refreshConfigQueued;
          this.refreshQueued = false;
          this.refreshDevicesQueued = false;
          this.refreshConfigQueued = false;
          if (includeDevices) {
            try { await this.refreshDevices(); }
            catch (e) { console.warn('device refresh failed', e); }
          }
          if (includeConfig || this.tab !== 'config') {
            try { await this.refreshTab(); }
            catch (e) { console.warn('tab refresh failed', e); }
          }
        }
      } finally {
        this.polling = false;
      }
    },

    poll() { return this.queueRefresh(true, false); },

    /* ---------- devices ---------- */
    async refreshDevices() {
      const [devs, uplinks] = await Promise.all([
        this.fetchJson('/api/devices'),
        this.fetchJson('/api/uplink').catch(() => [])
      ]);
      this.devs = this.asArray(devs);
      this.uplinks = {};
      for (const u of this.asArray(uplinks)) this.uplinks[u.ap] = u;
      for (const d of this.devs) {
        if (this.aliases[d.mac] === undefined) this.aliases[d.mac] = d.alias || '';
        if (this.allowlists[d.mac] === undefined) this.allowlists[d.mac] = (d.ip_allowlist || []).join(', ');
      }
      // keep active device valid
      if (this.activeDevice && !this.devs.find(d => d.mac === this.activeDevice)) {
        this.activeDevice = '';
      }
    },

    async updatePolicy(mac, k, v) {
      await this.fetchJson('/api/devices/' + encodeURIComponent(mac) + '/policy', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({[k]: v})
      });
      await this.refreshDevices();
    },

    async saveAlias(mac) {
      const v = (this.aliases[mac] || '').trim();
      await this.fetchJson('/api/devices/' + encodeURIComponent(mac) + '/policy', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({alias: v})
      });
      await this.refreshDevices();
    },

    async saveAllowlist(mac) {
      const v = (this.allowlists[mac] || '').trim();
      const allow = v ? v.split(',').map(s => s.trim()).filter(Boolean) : [];
      const d = await this.fetchJson('/api/devices/' + encodeURIComponent(mac) + '/ip_allowlist', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({allow})
      });
      if (d.error) alert(d.error);
      await this.refreshDevices();
    },

    async removeDevice(mac) {
      if (!confirm('Remove ' + mac + '?')) return;
      await this.fetchJson('/api/devices/' + encodeURIComponent(mac), {method: 'DELETE'});
      await this.refreshDevices();
    },

    async addDevice() {
      const mac = this.newMac.trim();
      try {
        await this.fetchJson('/api/devices/' + encodeURIComponent(mac) + '/policy', {
          method: 'POST',
          headers: {'content-type': 'application/json'},
          body: JSON.stringify({alias: mac})
        });
        this.addDevStatus = 'added';
        this.newMac = '';
        await this.refreshDevices();
      } catch (e) {
        this.addDevStatus = 'error: ' + e;
      }
    },

    isExpanded(mac) { return !!this.expandedMacs[mac]; },
    toggleExpanded(mac) { this.expandedMacs[mac] = !this.expandedMacs[mac]; },

    /* ---------- overview ---------- */
    async loadOverview() {
      this.serverInfo = await this.fetchJson('/api/server_info').catch(() => null);
      const total = this.devs.length;
      const online = this.devs.filter(d => d.online).length;
      const connected = this.devs.filter(d => d.nextunnel_connected_at).length;
      const registered = this.devs.filter(d => d.serve_config).length;
      const lastFetch = this.devs.map(d => d.last_seen).filter(Boolean).sort().pop() || 'never';
      const clients = this.asArray(
        await this.fetchJson('/api/clients').catch(() => [])
      );
      this.overviewData = {
        total,
        online,
        connected,
        registered,
        lastFetch,
        clients: clients.length,
        apsWithClients: new Set(clients.map(c => c.ap_mac)).size
      };
    },

    /* ---------- config ---------- */
    async loadSchema() {
      if (this.schema) return;
      this.schema = await this.fetchJson('/api/config/schema');
    },

    async loadConfig() {
      const requested = this.activeDevice;
      const deviceVersion = this.deviceVersion;
      const requestId = ++this.configRequestId;
      await this.loadSchema();
      if (this.activeDevice !== requested || this.deviceVersion !== deviceVersion ||
          this.configRequestId !== requestId) return;

      let d;
      let cur;
      if (requested) {
        d = await this.fetchJson('/api/devices/' + encodeURIComponent(requested) + '/config');
        cur = d.text || '';
      } else {
        [d, cur] = await Promise.all([
          this.fetchJson('/api/config'),
          this.fetchText('/api/config/current').catch(() => '')
        ]);
      }
      if (this.activeDevice !== requested || this.deviceVersion !== deviceVersion ||
          this.configRequestId !== requestId) return;

      this.cfg = {...(d.cfg || {})};
      this.overrides = d.overrides || '';
      this.append = d.append || '';
      this.previewText = cur;
      this.cfgOvrText = requested
        ? (d.has_override ? '(override active)' : '(inheriting default; Apply creates an override)')
        : '';
      this.cfgStatus = '';
      this.cfgWarnings = [];
      this.configDirty = false;
      this.previewDirty = false;
      this.configScope = requested;

      for (const f of this.schema.fields) {
        if (this.cfg[f.key] === undefined) this.cfg[f.key] = '';
      }

      const ns = [...new Set(Object.keys(this.cfg).map(k => {
        const match = /^vap(\d+):/.exec(k);
        return match ? +match[1] : null;
      }).filter(x => x !== null))].sort((a, b) => a - b);
      this.vaps = ns.map(n => ({n, editN: n}));
      this.vapRadios = {};
      for (const n of ns) {
        const on = this.schema.radios
          .filter(r => this.cfg['vap' + n + ':enabled_wifi' + r.id] === 'true')
          .map(r => '' + r.id);
        this.vapRadios[n] = on.join(',');
      }
    },

    async createOverride() {
      const m = this.activeDevice;
      if (!m) return;
      await this.fetchJson('/api/devices/' + encodeURIComponent(m) + '/config/override', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: '{}'
      });
      await this.loadConfig();
    },

    async deleteOverride() {
      const m = this.activeDevice;
      if (!m) return;
      await this.fetchJson('/api/devices/' + encodeURIComponent(m) + '/config', {method: 'DELETE'});
      await this.loadConfig();
    },

    cfgBody() {
      const form = {__vap_indices: this.vaps.map(v => v.n)};
      if (!this.schema) return {form, overrides: this.overrides, append: this.append};

      for (const f of this.schema.fields) {
        if (f.key in this.cfg) form[f.key] = this.cfg[f.key];
      }
      for (const v of this.vaps) {
        for (const vf of this.schema.vap_fields) {
          const key = 'vap' + v.n + ':' + vf[0];
          if (key in this.cfg) form[key] = this.cfg[key];
        }
        const on = this.vapRadios[v.n] ? this.vapRadios[v.n].split(',') : [];
        for (const r of this.schema.radios) {
          form['vap' + v.n + ':enabled_wifi' + r.id] = on.includes('' + r.id) ? 'true' : 'false';
        }
      }

      return {form, overrides: this.overrides, append: this.append};
    },

    async previewConfig(scope = this.activeDevice, deviceVersion = this.deviceVersion) {
      if (this.configScope !== scope || this.deviceVersion !== deviceVersion) {
        this.cfgStatus = 'configuration is still loading';
        return false;
      }
      const body = this.cfgBody();
      const bodyJson = JSON.stringify(body);
      const previewBefore = this.previewText;
      const requestId = ++this.configRequestId;
      try {
        const r = await this.fetchJson(this.cfgScoped('/preview', scope), {
          method: 'POST',
          headers: {'content-type': 'application/json'},
          body: bodyJson
        });
        if (this.activeDevice !== scope || this.deviceVersion !== deviceVersion ||
            this.configRequestId !== requestId) return false;
        if (JSON.stringify(this.cfgBody()) !== bodyJson || this.previewText !== previewBefore) {
          this.cfgStatus = 'configuration changed; preview again';
          return false;
        }
        this.previewText = r.text || '';
        this.cfgWarnings = this.asArray(r.warnings);
        this.configDirty = false;
        this.previewDirty = false;
        this.cfgStatus = 'preview ready';
        return true;
      } catch (e) {
        if (this.activeDevice === scope && this.deviceVersion === deviceVersion &&
            this.configRequestId === requestId) {
          this.cfgStatus = 'preview failed: ' + e;
          this.cfgWarnings = [];
        }
        return false;
      }
    },

    async applyConfig() {
      const scope = this.activeDevice;
      const deviceVersion = this.deviceVersion;
      if (this.configScope !== scope) {
        this.cfgStatus = 'configuration is still loading';
        return;
      }
      if (this.configDirty && this.previewDirty &&
          !confirm('Both the form and preview changed. Regenerate from the form and discard direct preview edits?')) return;
      if (this.configDirty && !(await this.previewConfig(scope, deviceVersion))) return;
      if (this.activeDevice !== scope || this.deviceVersion !== deviceVersion) return;
      const text = this.previewText;
      if (typeof text !== 'string' || !text.trim()) {
        this.cfgStatus = 'nothing to apply';
        return;
      }
      const requestId = this.configRequestId;
      const bodyBefore = JSON.stringify(this.cfgBody());
      const r = await fetch(this.cfgScoped('/raw', scope), {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({text})
      });
      if (r.status === 401) { location.href = '/login'; return; }
      if (this.activeDevice !== scope || this.deviceVersion !== deviceVersion ||
          this.configRequestId !== requestId) return;
      const status = r.ok ? 'applied' : 'apply failed (HTTP ' + r.status + ')';
      if (r.ok && (JSON.stringify(this.cfgBody()) !== bodyBefore ||
                   this.previewText !== text)) {
        this.cfgStatus = 'applied; newer edits remain unapplied';
        return;
      }
      if (r.ok) await this.loadConfig();
      this.cfgStatus = status;
    },

    addVap() {
      const ns = this.vaps.map(v => v.n);
      const n = ns.length ? Math.max(...ns) + 1 : 0;
      this.vaps.push({n, editN: n});
      this.vapRadios[n] = '';
      this.configDirty = true;
    },

    removeVap(n) {
      this.vaps = this.vaps.filter(v => v.n !== n);
      for (const k of Object.keys(this.cfg)) {
        if (k.startsWith('vap' + n + ':')) delete this.cfg[k];
      }
      delete this.vapRadios[n];
      this.configDirty = true;
    },

    renameVap(index, raw) {
      const row = this.vaps[index];
      const oldN = row.n;
      const newN = Number(raw);
      if (!Number.isInteger(newN) || newN < 0 ||
          this.vaps.some((v, i) => i !== index && v.n === newN)) {
        row.editN = oldN;
        return;
      }
      if (oldN === newN) return;
      const prefix = 'vap' + oldN + ':';
      const updates = {};
      for (const k of Object.keys(this.cfg)) {
        if (k.startsWith(prefix)) {
          updates[k] = 'vap' + newN + ':' + k.slice(prefix.length);
        }
      }
      for (const [oldK, newK] of Object.entries(updates)) {
        this.cfg[newK] = this.cfg[oldK];
        delete this.cfg[oldK];
      }
      this.vapRadios[newN] = this.vapRadios[oldN] || '';
      delete this.vapRadios[oldN];
      row.n = newN;
      row.editN = newN;
      this.vaps.sort((a, b) => a.n - b.n);
      this.configDirty = true;
    },

    /* ---------- wireless ---------- */
    async loadWireless() {
      const mac = this.activeDevice;
      const url = name => mac
        ? '/api/devices/' + encodeURIComponent(mac) + '/' + name
        : '/api/' + name;
      const [clientRows, wids, radio, health, rfenv, bleRows] = await Promise.all([
        this.fetchJson(url('clients')).catch(() => []),
        this.fetchJson(url('wids')).catch(() => null),
        this.fetchJson(url('radio_status')).catch(() => []),
        this.fetchJson(url('wireless_health')).catch(() => null),
        this.fetchJson(url('rf_environment')).catch(() => []),
        this.fetchJson(url('ble')).catch(() => [])
      ]);
      if (this.activeDevice !== mac || this.tab !== 'wireless') return;

      const withAp = row => ({...row, ap: row.ap || row.ap_mac || mac || ''});
      this.clients = this.asArray(clientRows).map(withAp);
      this.wids = {
        rogue_aps: this.asArray(wids && wids.rogue_aps).map(withAp),
        probing_devices: this.asArray(wids && wids.probing_devices).map(withAp),
        rogue_clients: this.asArray(wids && wids.rogue_clients).map(withAp)
      };
      this.radioStatus = this.asArray(radio).map(withAp);
      this.health = health || {clients: [], alerts: [], clients_alerting: 0};
      this.rfEnv = this.asArray(rfenv).map(withAp);
      this.ble = this.asArray(bleRows).map(withAp);
      const cols = new Set();
      for (const b of this.ble) {
        Object.keys(b).forEach(k => {
          if (k !== 'ap' && k !== 'type') cols.add(k);
        });
      }
      this.bleCols = [...cols];
    },

    fmtDuration(s) {
      const n = parseInt(s, 10);
      if (!Number.isFinite(n)) return s || '';
      if (n < 60) return n + 's';
      if (n < 3600) return Math.floor(n / 60) + 'm' + (n % 60 ? (n % 60) + 's' : '');
      const h = Math.floor(n / 3600);
      const m = Math.round((n % 3600) / 60);
      if (h < 24) return h + 'h' + (m ? m + 'm' : '');
      return Math.floor(h / 24) + 'd' + (h % 24 ? (h % 24) + 'h' : '');
    },

    fmtSecs(v) {
      if (v === null || v === undefined) return '\u2013';
      return v < 10 ? v.toFixed(2) : String(Math.round(v));
    },

    topUtil(list) {
      return this.asArray(list).slice()
        .sort((a, b) => b.utilization - a.utilization).slice(0, 8);
    },

    uplinkSummary(mac) {
      const u = this.uplinks[mac];
      if (!u) return '';
      const parts = [
        'uplink ' + (u.iface || 'wired0') + ': ' +
          (u.speed || '?') + ' Mbps ' + (u.duplex || ''),
        'LLDP PoE ' + (u.lldp_poe_alloc || '0') + ' W'
      ];
      if (u.lldp_upoe_capable === 'true') parts.push('UPOE');
      if (u.lldp_bt_capable === 'true') parts.push('802.3bt');
      return parts.join(' \u00b7 ');
    },

    /* ---------- live tools ---------- */
    async loadCaptures() {
      this.captures = this.asArray(
        await this.fetchJson('/api/captures').catch(() => []));
    },

    async deleteCapture(name) {
      if (!confirm('delete ' + name + ' ?')) return;
      const r = await fetch('/api/captures/' + encodeURIComponent(name),
                            {method: 'DELETE'});
      if (r.status === 401) { location.href = '/login'; return; }
      await this.loadCaptures();
    },

    fmtBytes(n) {
      const v = Number(n) || 0;
      if (v < 1024) return v + ' B';
      if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
      return (v / 1048576).toFixed(1) + ' MB';
    },

    ltToolChanged() {
      if (this.lt.tool === 'tcp_test' && !this.lt.args.target) {
        this.lt.args.target = 'mock';
      } else if (this.lt.tool !== 'tcp_test' && this.lt.args.target === 'mock') {
        this.lt.args.target = '';
      }
    },

    async ltRun() {
      const mac = this.activeDevice;
      if (!mac) { alert('Select a device first'); return; }
      if (this.lt.running) return;
      this.lt.running = true;
      this.lt.hash = null;
      this.lt.status = 'running\u2026';
      this.lt.output = '';
      try {
        if (['pcap', 'airpcap'].includes(this.lt.tool)) {
          const args = {...this.lt.args};
          args.engine = this.lt.tool === 'airpcap' ? 'air' : 'interface';
          const r = await this.fetchJson(
            '/api/devices/' + encodeURIComponent(mac) + '/livetools/capture', {
              method: 'POST',
              headers: {'content-type': 'application/json'},
              body: JSON.stringify({args})
            });
          this.lt.hash = r.session_hash || null;
          this.lt.output = r.ok
            ? ('saved: ' + r.file + '  (' + this.fmtBytes(r.size) +
               (r.complete === false ? ', cut short' : '') + ')')
            : ('capture failed: ' + (r.error || 'unknown'));
          this.lt.status = r.elapsed != null ? r.elapsed + 's' : '';
          await this.loadCaptures();
          return;
        }
        const r = await this.fetchJson(
          '/api/devices/' + encodeURIComponent(mac) + '/livetools/run', {
            method: 'POST',
            headers: {'content-type': 'application/json'},
            body: JSON.stringify({tool: this.lt.tool, args: this.lt.args})
          });
        this.lt.hash = r.session_hash || null;
        this.lt.output = r.output || r.error || '(no output)';
        this.lt.status = (r.complete === false ? 'cut by timeout \u00b7 ' : '') +
          (r.elapsed != null ? r.elapsed + 's' : '');
      } catch (e) {
        this.lt.output = 'run failed: ' + (e.message || e);
        this.lt.status = '';
      } finally {
        this.lt.running = false;
      }
    },

    async ltStop() {
      const mac = this.activeDevice;
      if (!mac || !this.lt.hash) return;
      try {
        const r = await this.fetchJson(
          '/api/devices/' + encodeURIComponent(mac) + '/livetools/stop', {
            method: 'POST',
            headers: {'content-type': 'application/json'},
            body: JSON.stringify({session_hash: this.lt.hash})
          });
        this.lt.status = r.message || '';
      } catch (e) {
        this.lt.status = 'stop failed';
      }
    },

    /* ---------- nextunnel ---------- */
    async loadNextunnel() {
      const mac = this.activeDevice;
      const url = name => mac
        ? '/api/devices/' + encodeURIComponent(mac) + '/' + name
        : '/api/' + name;
      const [nt, dp, eventRows, ml] = await Promise.all([
        this.fetchJson(url('nextunnel')).catch(() => null),
        this.fetchJson(url('tunnel')).catch(() => null),
        this.fetchJson(url('tunnel_events')).catch(() => []),
        mac ? this.fetchJson(url('msglog')).catch(() => null) : Promise.resolve(null)
      ]);
      if (this.activeDevice !== mac || this.tab !== 'nextunnel') return;

      this.ntStatus = nt;
      this.ntStale = !nt || !nt.enabled || (mac && !nt.session);
      this.dpStatus = dp;
      this.tunnelEvents = this.normalizeEvents(eventRows);
      this.loadCaptures();

      if (mac) {
        this.msglog = {
          enabled: false,
          available: false,
          ...(ml || {}),
          messages: this.asArray(ml && ml.messages)
        };
        this.msglogSel = this.msglog.enabled ? 'true' : 'false';
        this.msglogState = ml
          ? (ml.available ? (ml.enabled ? 'capturing' : 'off') : 'no session')
          : 'unavailable';
      } else {
        this.msglog = {enabled: false, available: false, messages: []};
        this.msglogSel = 'false';
        this.msglogState = '';
      }
    },

    async setMsglog() {
      const mac = this.activeDevice;
      if (!mac) { alert('Select a device first'); return; }
      const enabled = this.msglogSel === 'true';
      const r = await fetch('/api/devices/' + encodeURIComponent(mac) + '/msglog', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({enabled})
      });
      if (r.status === 401) { location.href = '/login'; return; }
      this.msglogState = r.ok ? (enabled ? 'capturing' : 'off') : 'failed';
      if (r.ok) this.msglog.enabled = enabled;
    },

    async rawFetch() {
      const mac = this.activeDevice;
      if (!mac) { alert('Select a device first'); return; }
      if (this.rawBusy) return;
      const r = await fetch('/api/tunnel/http_get?mac=' + encodeURIComponent(mac) + '&path=' + encodeURIComponent(this.rawPath)).catch(() => null);
      if (!r) { this.rawOut = 'request failed'; return; }
      const text = await r.text();
      this.rawOut = r.ok ? text : ('HTTP ' + r.status + ': ' + text);
    },

    parseEvhttpdResponse(text) {
      const marker = text.indexOf('\r\n\r\n');
      if (marker < 0 || !text.startsWith('HTTP/')) {
        return {status: 200, body: text.trim()};
      }
      const headers = text.slice(0, marker);
      const match = headers.match(/^HTTP\/\S+\s+(\d+)/);
      let body = text.slice(marker + 4);
      if (/transfer-encoding:\s*chunked/i.test(headers)) {
        let offset = 0;
        let decoded = '';
        while (offset < body.length) {
          const lineEnd = body.indexOf('\r\n', offset);
          if (lineEnd < 0) break;
          const size = Number.parseInt(body.slice(offset, lineEnd).trim(), 16);
          if (!Number.isFinite(size) || size === 0) break;
          offset = lineEnd + 2;
          decoded += body.slice(offset, offset + size);
          offset += size + 2;
        }
        body = decoded;
      }
      return {
        status: match ? Number(match[1]) : 500,
        body: body.trim()
      };
    },

    async rawTunnelGet(mac, path) {
      const url = '/api/tunnel/http_get?mac=' + encodeURIComponent(mac) +
        '&path=' + encodeURIComponent(path);
      const r = await fetch(url);
      if (r.status === 401) {
        location.href = '/login';
        throw new Error('authentication required');
      }
      const text = await r.text();
      if (!r.ok) throw new Error('HTTP ' + r.status + ': ' + text.trim());
      const inner = this.parseEvhttpdResponse(text);
      if (inner.status >= 400) throw new Error('evhttpd HTTP ' + inner.status);
      return inner.body;
    },

    async rawHealth() {
      const mac = this.activeDevice;
      if (!mac) { alert('Select a device first'); return; }
      if (this.rawBusy) return;
      this.rawBusy = true;
      this.rawOut = 'collecting health data...';

      const readFile = path => this.rawTunnelGet(
        mac, '/read_file?file=' + encodeURIComponent(path));
      const number = value => Number(String(value).trim());

      // 增量渲染：数据落到 acc 即重绘，未到的项显示 …
      const acc = {system: {}, zones: [], radios: [], wifi2Temp: null,
                   power: {}, leds: {}, disk: null};
      const g = (obj, key) => (obj && obj[key] !== undefined) ? obj[key] : '\u2026';
      const fmt = value => Number.isFinite(value) ? value.toFixed(1) : 'n/a';
      const hwmonBase = '/sys/class/hwmon/hwmon0/';
      const ledBase = '/sys/class/leds/';
      const render = () => {
        const system = acc.system, power = acc.power, leds = acc.leds;
        const mem = system['/proc/meminfo'] || '';
        const memValue = key => {
          const match = mem.match(new RegExp('^' + key + ':\\s+(\\d+)', 'm'));
          return match ? Number(match[1]) : NaN;
        };
        const uptime = number((system['/proc/uptime'] || '0').split(/\s+/)[0]);
        const curFreq = number(system['/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq']) / 1000;
        const maxFreq = number(system['/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq']) / 1000;
        const lines = [
          'MR56 health via nextunnel',
          'device: ' + mac,
          '',
          '[system]',
          'uptime: ' + (system['/proc/uptime'] ? fmt(uptime / 3600) + ' h' : '\u2026'),
          'loadavg: ' + g(system, '/proc/loadavg'),
          'memory: ' + fmt(memValue('MemAvailable') / 1024) + ' MiB available / ' +
            fmt(memValue('MemTotal') / 1024) + ' MiB total',
          'cpu frequency: ' + fmt(curFreq) + ' / ' + fmt(maxFreq) + ' MHz',
          'boot: reason=' + g(system, '/BOOT_REASON') +
            ' last=' + g(system, '/LAST_BOOT_COUNT') +
            ' current=' + g(system, '/storage/BOOT_COUNT'),
          'wired0: ' + g(system, '/sys/class/net/wired0/speed') + ' Mb/s ' +
            g(system, '/sys/class/net/wired0/duplex'),
          '',
          '[SoC thermal zones]'
        ];
        for (const zone of acc.zones) {
          lines.push('thermal_zone' + zone.zone + ' (tsens_tz_sensor' +
            zone.sensor + '): ' + zone.temp + ' C');
        }
        if (acc.zones.length < 12) lines.push('\u2026');
        lines.push('', '[radio thermal]');
        for (const radio of acc.radios) {
          lines.push(radio.radio + ': ' + radio.temp + ' C, dc=' + radio.dc +
            ', mode=' + radio.mode + ', off=' + radio.off +
            ', thlvl=' + radio.thlvl);
        }
        if (acc.radios.length < 2) lines.push('\u2026');
        lines.push('wifi2: ' + (acc.wifi2Temp == null ? '\u2026' : acc.wifi2Temp));
        lines.push(
          '',
          '[power monitor]',
          'device: ' + g(power, hwmonBase + 'name'),
          'bus voltage: ' + fmt(number(power[hwmonBase + 'in1_input']) / 1000) + ' V',
          'shunt voltage: ' + g(power, hwmonBase + 'in0_input') + ' mV',
          'current: ' + g(power, hwmonBase + 'curr1_input') + ' mA',
          'power: ' + fmt(number(power[hwmonBase + 'power1_input']) / 1000000) + ' W',
          'power_source_is_adapter: ' + g(system, '/meraki_gpio/power_source_is_adapter'),
          'poe_is_af: ' + g(system, '/meraki_gpio/poe_is_af'),
          '',
          '[LED software state]',
          'orange=' + g(leds, ledBase + 'power:orange/brightness') +
            ' white=' + g(leds, ledBase + 'power:white/brightness') +
            ' blue=' + g(leds, ledBase + 'tricolor0:blue/brightness') +
            ' green=' + g(leds, ledBase + 'tricolor0:green/brightness') +
            ' red=' + g(leds, ledBase + 'tricolor0:red/brightness'),
          '',
          '[storage]',
          acc.disk == null ? '\u2026' : acc.disk
        );
        return lines.join('\n');
      };
      const update = () => {
        if (this.activeDevice === mac) this.rawOut = render();
      };

      try {
        update();
        const systemPaths = [
          '/proc/uptime',
          '/proc/loadavg',
          '/proc/meminfo',
          '/BOOT_REASON',
          '/LAST_BOOT_COUNT',
          '/storage/BOOT_COUNT',
          '/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq',
          '/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq',
          '/sys/class/net/wired0/speed',
          '/sys/class/net/wired0/duplex',
          '/meraki_gpio/power_source_is_adapter',
          '/meraki_gpio/poe_is_af'
        ];
        for (const path of systemPaths) {
          acc.system[path] = await readFile(path);
          update();
        }
        for (let i = 0; i < 12; i += 1) {
          const path = '/sys/class/thermal/thermal_zone' + i + '/temp';
          acc.zones.push({zone: i, sensor: i + 4,
                          temp: number(await readFile(path))});
          update();
        }
        for (const radio of ['wifi0', 'wifi1']) {
          const base = '/sys/class/net/' + radio + '/thermal/';
          const values = {};
          for (const key of ['temp', 'dc', 'mode', 'off', 'thlvl']) {
            values[key] = await readFile(base + key);
            update();
          }
          acc.radios.push({
            radio,
            temp: number(values.temp),
            dc: values.dc,
            mode: values.mode,
            off: values.off,
            thlvl: values.thlvl
          });
          update();
        }
        try {
          acc.wifi2Temp = (await readFile('/sys/class/net/wifi2/thermal/temp')) + ' C';
        } catch (_) {
          acc.wifi2Temp = 'unavailable on this firmware';
        }
        update();
        for (const key of ['name', 'curr1_input', 'in0_input', 'in1_input',
                           'power1_input']) {
          acc.power[hwmonBase + key] = await readFile(hwmonBase + key);
          update();
        }
        for (const key of ['power:orange/brightness', 'power:white/brightness',
                           'tricolor0:blue/brightness',
                           'tricolor0:green/brightness',
                           'tricolor0:red/brightness']) {
          acc.leds[ledBase + key] = await readFile(ledBase + key);
          update();
        }
        try { acc.disk = await this.rawTunnelGet(mac, '/df'); } catch (_) {
          acc.disk = 'unavailable';
        }
        update();
      } catch (err) {
        if (this.activeDevice === mac) {
          this.rawOut = render() + '\n\nhealth fetch failed: ' +
            (err.message || String(err));
        }
      } finally {
        this.rawBusy = false;
      }
    },

    /* ---------- syslog ---------- */
    async loadSyslog() {
      const mac = this.activeDevice;
      const url = mac
        ? '/api/devices/' + encodeURIComponent(mac) + '/events'
        : '/api/events';
      const events = await this.fetchJson(url).catch(() => []);
      if (this.activeDevice === mac && this.tab === 'syslog') {
        this.syslogEvents = this.normalizeEvents(events);
      }
    },

    /* ---------- auth ---------- */
    logout() {
      fetch('/logout', {method: 'POST'}).then(() => location.href = '/login');
    }
  }));
});
