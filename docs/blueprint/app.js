/* ============================================================
   数通协议解析引擎 · 竞品调研与实施蓝图
   交互脚本：TCP 报文头字段级解析（RFC 9293）+ 表格检索 + 目录联动
   无外部依赖
   ============================================================ */
(function () {
  'use strict';

  /* ---------------- 通用小工具 ---------------- */
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.prototype.slice.call((r || document).querySelectorAll(s));

  function hexToBytes(str) {
    const clean = String(str).replace(/[^0-9a-fA-F]/g, '');
    const out = [];
    for (let i = 0; i + 1 < clean.length; i += 2) out.push(parseInt(clean.substr(i, 2), 16));
    return new Uint8Array(out);
  }
  const be16 = (b, o) => (b[o] << 8) | b[o + 1];
  const be32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];

  /* ============================================================
     1. TCP 报文头字段级解析（RFC 9293 §3.1 + IANA TCP Parameters）
     ============================================================ */

  const TCP_OPTIONS = {
    0:  ['EOL', '选项列表结束；其后必须是零填充'],
    1:  ['NOP', '填充/对齐，接收方不得假设发送方使用了 NOP'],
    2:  ['MSS', '最大段长，仅可出现在 SYN 中'],
    3:  ['Window Scale', '窗口缩放移位计数，仅 SYN；倍数 = 1<<shift'],
    4:  ['SACK Permitted', '声明支持选择性确认，仅 SYN'],
    5:  ['SACK', 'SACK 块列表，(Left,Right) 各 32 位，Right 为闭区间'],
    6:  ['Echo', '已废弃（被 kind 8 取代）'],
    7:  ['Echo Reply', '已废弃（被 kind 8 取代）'],
    8:  ['Timestamps', 'TSval(4) + TSecr(4)；RTT 测量 + PAWS'],
    9:  ['Partial Order Permitted', '已废弃'],
    10: ['Partial Order Profile', '已废弃'],
    19: ['MD5 Signature', '旧 TCP 认证，已被 kind 29 取代'],
    28: ['User Timeout', '用户超时毫秒数'],
    29: ['TCP-AO', 'TCP 认证选项（取代 MD5）'],
    30: ['MPTCP', '多路径 TCP 子类型'],
    34: ['TCP Fast Open', 'TFO cookie'],
    69: ['TCP-ENO', '加密协商'],
    172:['AccECN0', '精确 ECN 反馈'],
    174:['AccECN1', '精确 ECN 反馈']
  };

  const FLAGS = [
    ['CWR', 0x80, '拥塞窗口已缩小 (RFC 3168)'],
    ['ECE', 0x40, 'ECN-Echo (RFC 3168)'],
    ['URG', 0x20, '紧急指针有效；现代实现不应使用'],
    ['ACK', 0x10, '确认号字段有效'],
    ['PSH', 0x08, '立即推送给应用'],
    ['RST', 0x04, '复位连接'],
    ['SYN', 0x02, '同步序列号，占 1 个序号'],
    ['FIN', 0x01, '无更多数据，占 1 个序号']
  ];

  function parseTcp(bytes, opts) {
    opts = opts || {};
    const res = { fields: [], options: [], issues: [], flags: {}, notes: [] };
    if (bytes.length < 20) {
      res.issues.push({ code: 'TRUNCATED', msg: '不足 20 字节，无法解析 TCP 固定首部' });
      return res;
    }

    const byte12 = bytes[12];
    const doff = byte12 >> 4;
    const hdrLen = doff * 4;
    const flagsByte = bytes[13];
    const winRaw = be16(bytes, 14);
    const cksum = be16(bytes, 16);
    const urg = be16(bytes, 18);

    res.flags = { AE: !!(byte12 & 0x10) };
    FLAGS.forEach(f => { res.flags[f[0]] = !!(flagsByte & f[1]); });

    const F = (name, cn, off, len, value, note, mask) =>
      res.fields.push({ name, cn, off, len, value, note: note || '', mask: mask || null });

    F('tcp.srcport', '源端口', 0, 2, be16(bytes, 0), '大端；0–1023 系统端口 / 1024–49151 注册 / 49152–65535 动态');
    F('tcp.dstport', '目的端口', 2, 2, be16(bytes, 2), '大端；与源端口共同构成四元组');
    F('tcp.seq', '序列号', 4, 4, be32(bytes, 4), '有 SYN 时为 ISN；32 位模 2³² 循环；SYN/FIN 各占 1 个序号');
    F('tcp.ack', '确认号', 8, 4, be32(bytes, 8), 'ACK=1 时有效，含义是"期望收到的下一个序号"');
    F('tcp.doff', '数据偏移', 12, 1, doff, '单位是 32 位字，首部长 = 值×4；合法 5–15（20–60 字节）', 0xf0);
    F('tcp.ae', 'AE (Accurate ECN)', 12, 1, res.flags.AE ? 1 : 0, 'RFC 9768；原 NS 位（RFC 3540 → RFC 8311 已降为 Historic）', 0x10);
    F('tcp.rsvd', '保留位', 12, 1, (byte12 & 0xe0) >> 5, '发送时 MUST 置 0，接收时 MUST 忽略', 0xe0);
    FLAGS.forEach(f => F('tcp.flags.' + f[0].toLowerCase(), f[0], 13, 1, res.flags[f[0]] ? 1 : 0, f[2], f[1]));
    F('tcp.window', '窗口', 14, 2, winRaw, '16 位原始值；真实窗口 = 值 << 对方通告的 shift；SYN 本身不缩放');
    F('tcp.checksum', '校验和', 16, 2, cksum, '覆盖伪首部 + 首部 + 数据；计算时本字段按 0 代入；结果为 0 时发送 0xFFFF');
    F('tcp.urgptr', '紧急指针', 18, 2, urg, '仅 URG=1 时解释；指向紧急数据之后那个字节的序号');
    F('tcp.hdrlen', '首部长度', 12, 1, hdrLen, '= doff × 4；数据起始 = 首部长度', null);

    // ---- 选项区 ----
    const optEnd = Math.min(hdrLen, bytes.length);
    let p = 20;
    while (p < optEnd) {
      const kind = bytes[p];
      if (kind === 0) {
        res.options.push({ kind: 0, len: 1, off: p, name: 'EOL', note: '选项列表结束，其后为零填充' });
        break;
      }
      if (kind === 1) {
        res.options.push({ kind: 1, len: 1, off: p, name: 'NOP', note: '填充/对齐' });
        p += 1;
        continue;
      }
      const len = bytes[p + 1];
      if (!len || len < 2 || p + len > optEnd) {
        res.issues.push({ code: 'LENGTH_OVERFLOW', msg: '选项 Kind=' + kind + ' 的 Length 非法（' + len + '），选项区终止解析', at: p });
        break;
      }
      const meta = TCP_OPTIONS[kind] || ['Unknown', '未分配的 TCP 选项 Kind'];
      const opt = { kind, len, off: p, name: meta[0], note: meta[1], data: bytes.slice(p + 2, p + len) };
      if (kind === 2) opt.detail = 'MSS = ' + be16(bytes, p + 2);
      else if (kind === 3) opt.detail = 'shift = ' + bytes[p + 2] + ' → 倍数 2^' + bytes[p + 2] + ' = ' + (1 << bytes[p + 2]);
      else if (kind === 4) opt.detail = '声明支持 SACK';
      else if (kind === 8) {
        opt.detail = 'TSval = ' + be32(bytes, p + 2) + ' / TSecr = ' + be32(bytes, p + 6);
        opt.tsval = be32(bytes, p + 2); opt.tsecr = be32(bytes, p + 6);
      } else if (kind === 5) {
        const n = (len - 2) / 8; const blocks = [];
        for (let i = 0; i < n; i++) blocks.push('[' + be32(bytes, p + 2 + i * 8) + ',' + be32(bytes, p + 6 + i * 8) + ']');
        opt.detail = blocks.join(' ') + '（Right 为闭区间）';
      } else if (kind === 28) opt.detail = '毫秒';
      else opt.detail = '数据 ' + opt.data.length + ' 字节';
      res.options.push(opt);
      p += len;
    }
    if (res.options.length && res.options[res.options.length - 1].kind !== 0) {
      res.notes.push('选项区未以 EOL 结束，剩余字节按零填充处理（RFC 9293 MUST-69）');
    }

    // ---- 校验和 ----
    if (opts.src && opts.dst) {
      const pseudo = new Uint8Array(12);
      pseudo.set(opts.src, 0); pseudo.set(opts.dst, 4);
      pseudo[8] = 0; pseudo[9] = 6;
      pseudo[10] = (bytes.length >> 8) & 0xff; pseudo[11] = bytes.length & 0xff;
      const buf = new Uint8Array(12 + bytes.length);
      buf.set(pseudo, 0); buf.set(bytes, 12);
      let sum = 0;
      for (let i = 0; i + 1 < buf.length; i += 2) {
        sum += (buf[i] << 8) | buf[i + 1];
        sum = (sum & 0xffff) + (sum >> 16);
      }
      if (buf.length % 2) { sum += buf[buf.length - 1] << 8; sum = (sum & 0xffff) + (sum >> 16); }
      res.checksum = (sum === 0xffff) ? 'OK' : 'BAD';
    } else {
      res.checksum = 'NA';
    }
    return res;
  }

  /* ---------------- TCP 演示渲染 ---------------- */
  function renderHexGrid(bytes, fields, options) {
    const g = $('#hexgrid');
    if (!g) return;
    let html = '';
    for (let off = 0; off < bytes.length; off += 16) {
      html += '<tr><td class="off">' + off.toString(16).padStart(4, '0') + '</td>';
      let asc = '';
      for (let i = 0; i < 16; i++) {
        const idx = off + i;
        if (idx >= bytes.length) { html += '<td class="b" style="opacity:.18">··</td><td class="sp"></td>'; continue; }
        const v = bytes[idx];
        asc += (v >= 32 && v < 127) ? String.fromCharCode(v) : '.';
        html += '<td class="b" data-off="' + idx + '">' + v.toString(16).padStart(2, '0') + '</td><td class="sp"></td>';
      }
      html += '<td class="asc">' + esc(asc) + '</td></tr>';
    }
    g.innerHTML = html;
  }
  function esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

  function renderFields(res) {
    const box = $('#fieldlist');
    if (!box) return;
    let h = '';
    res.fields.forEach((f, idx) => {
      let v = f.value;
      if (f.name === 'tcp.seq' || f.name === 'tcp.ack') v = '0x' + f.value.toString(16).padStart(8, '0') + '  (' + f.value + ')';
      else if (f.name === 'tcp.checksum' || f.name === 'tcp.window' || f.name === 'tcp.urgptr') v = '0x' + f.value.toString(16).padStart(4, '0') + '  (' + f.value + ')';
      else if (f.name === 'tcp.doff') v = f.value + '  → 首部 ' + (f.value * 4) + ' 字节';
      else if (f.mask !== null && f.mask !== undefined && f.name.indexOf('flags.') < 0 && f.name !== 'tcp.ae') v = '0x' + f.value.toString(16);
      h += '<div class="frow" data-idx="' + idx + '" data-off="' + f.off + '" data-len="' + f.len + '">'
        + '<div class="fn">' + f.name + '<em>' + f.cn + '</em></div>'
        + '<div class="fv"><b class="mono">' + v + '</b>'
        + (f.mask !== null && f.mask !== undefined ? ' <span class="tag no">mask 0x' + f.mask.toString(16) + '</span>' : '')
        + ' <span class="fc">偏移 ' + f.off + '–' + (f.off + f.len - 1) + '</span>'
        + '<div class="fc">' + f.note + '</div></div></div>';
    });
    if (res.options.length) {
      h += '<div class="frow" style="cursor:default"><div class="fn">options<em>选项区</em></div><div class="fv"></div></div>';
    }
    box.innerHTML = h;
  }

  function renderOptions(res) {
    const box = $('#optlist');
    if (!box) return;
    if (!res.options.length) { box.innerHTML = '<div class="fc" style="padding:10px">该报文无 TCP 选项</div>'; return; }
    let h = '';
    res.options.forEach(o => {
      h += '<div class="optrow"><div class="k">Kind ' + o.kind + '</div><div class="l">len=' + o.len + '</div>'
        + '<div><b>' + o.name + '</b>' + (o.detail ? ' — <span class="mono" style="color:#9fe0a0">' + o.detail + '</span>' : '')
        + '<div class="fc">' + o.note + '</div></div></div>';
    });
    box.innerHTML = h;
  }

  function renderBits(res) {
    const box = $('#bitdiag');
    if (!box) return;
    const order = ['CWR', 'ECE', 'URG', 'ACK', 'PSH', 'RST', 'SYN', 'FIN'];
    let h = '';
    order.forEach(n => {
      const f = FLAGS.find(x => x[0] === n);
      h += '<div class="bit' + (res.flags[n] ? ' on' : '') + '"><b>' + n + '</b><span>' + (res.flags[n] ? '1' : '0') + '</span></div>';
    });
    h += '<div class="bit' + (res.flags.AE ? ' on' : '') + '"><b>AE</b><span>' + (res.flags.AE ? '1' : '0') + '</span></div>';
    h += '<div class="bit"><b>Doff</b><span>' + res.fields.find(f => f.name === 'tcp.doff').value + '</span></div>';
    box.innerHTML = h;
  }

  function highlight(off, len, cls) {
    $$('#hexgrid .b').forEach(td => {
      const o = parseInt(td.getAttribute('data-off'), 10);
      td.classList.remove('hl', 'sel');
      if (o >= off && o < off + len) td.classList.add(cls || 'hl');
    });
  }

  function initTcpDemo() {
    const ta = $('#hexin');
    if (!ta) return;
    const presets = {
      syn: 'c6 18 1f 90 cc d0 0a c4 00 00 00 00 a0 02 aa aa fe 30 00 00 02 04 ff d7 04 02 08 0a 20 c7 bc f6 00 00 00 00 01 03 03 0b',
      data: 'c6 18 1f 90 69 4c 50 de 80 18 00 16 01 ef 00 00 01 01 08 0a 20 c7 bc f6 20 c7 bc f6 47 45 54 20 2f 50 61 63 70 70 61 63 6b 61 67 65 2e 68 74 6d 6c 3f 73 79 73 49 44 3d 32 20 48 54 54 50 2f 31 2e 31 0d 0a',
      fin: 'c6 18 1f 90 94 6d 47 f9 80 10 00 e4 66 1a 00 00 01 01 08 0a 20 c7 bd 59 20 c7 bd 59'
    };
    $$('[data-preset]').forEach(b => b.addEventListener('click', () => { ta.value = presets[b.getAttribute('data-preset')]; run(); }));

    function run() {
      const bytes = hexToBytes(ta.value);
      const src = hexToBytes(($('#ipsrc') || {}).value || '');
      const dst = hexToBytes(($('#ipdst') || {}).value || '');
      const res = parseTcp(bytes, { src: src.length === 4 ? src : null, dst: dst.length === 4 ? dst : null });
      renderHexGrid(bytes, res.fields, res.options);
      renderFields(res);
      renderOptions(res);
      renderBits(res);
      const vc = $('#verifybox');
      if (vc) {
        if (res.checksum === 'OK') vc.className = 'verify ok';
        else if (res.checksum === 'BAD') vc.className = 'verify bad';
        else vc.className = 'verify na';
        vc.textContent = res.checksum === 'OK'
          ? '✓ IPv4 伪首部校验和验证通过（RFC 1071 反码和 = 0xFFFF）'
          : res.checksum === 'BAD'
            ? '✗ 校验和不匹配 —— 可能为网卡 checksum offload 未填充，或伪首部参数填写有误'
            : '未提供 IPv4 源/目的地址，跳过校验和验证（TCP 校验和必须覆盖伪首部）';
      }
      const iss = $('#issuebox');
      if (iss) {
        iss.innerHTML = res.issues.map(i => '<div class="verify bad">✗ ' + i.msg + (i.at !== undefined ? '（偏移 ' + i.at + '）' : '') + '</div>').join('')
          + res.notes.map(n => '<div class="verify na">ℹ ' + n + '</div>').join('');
      }
      const ws = $('#winscale');
      if (ws) {
        const o = res.options.filter(x => x.kind === 3)[0];
        ws.innerHTML = o
          ? '握手协商到 <b>Window Scale shift = ' + o.detail.replace(/.*shift = (\d+).*/, '$1') + '</b> → 本端窗口原始值需 ×' + (1 << parseInt(o.detail.replace(/.*shift = (\d+).*/, '$1'), 10)) + ' 才是真实窗口'
          : '本包未携带 Window Scale 选项（shift = 0，窗口不缩放）';
      }
    }
    ta.addEventListener('input', run);
    $$('#ipsrc,#ipdst').forEach(i => i.addEventListener('input', run));
    $('#btnrun') && $('#btnrun').addEventListener('click', run);
    run();
  }

  /* ---------------- 表格检索 ---------------- */
  function initTableFilter() {
    $$('[data-filter-for]').forEach(inp => {
      const id = inp.getAttribute('data-filter-for');
      const table = document.getElementById(id);
      if (!table) return;
      const chips = document.querySelectorAll('[data-chip-for="' + id + '"]');
      let active = 'ALL';
      const apply = () => {
        const q = inp.value.trim().toLowerCase();
        let shown = 0;
        $$('tbody tr', table).forEach(tr => {
          const txt = tr.textContent.toLowerCase();
          const cat = (tr.getAttribute('data-cat') || '').toUpperCase();
          const okQ = !q || txt.indexOf(q) >= 0;
          const okC = active === 'ALL' || cat === active;
          const show = okQ && okC;
          tr.style.display = show ? '' : 'none';
          if (show) shown++;
        });
        const c = document.querySelector('[data-count-for="' + id + '"]');
        if (c) c.textContent = shown + ' / ' + $$('tbody tr', table).length + ' 行';
      };
      inp.addEventListener('input', apply);
      chips.forEach(ch => ch.addEventListener('click', () => {
        active = ch.getAttribute('data-cat') || 'ALL';
        chips.forEach(x => x.classList.toggle('on', x === ch));
        apply();
      }));
      apply();
    });
  }

  /* ---------------- 目录联动 ---------------- */
  function initScrollSpy() {
    const links = $$('nav.toc a');
    const map = {};
    links.forEach(a => { const id = a.getAttribute('href').slice(1); const el = document.getElementById(id); if (el) map[id] = a; });
    const obs = new IntersectionObserver(entries => {
      entries.forEach(e => {
        if (e.isIntersecting) {
          links.forEach(a => a.classList.remove('active'));
          if (map[e.target.id]) map[e.target.id].classList.add('active');
        }
      });
    }, { rootMargin: '-15% 0px -70% 0px', threshold: 0 });
    Object.keys(map).forEach(id => { const el = document.getElementById(id); if (el) obs.observe(el); });
  }

  /* ---------------- 来源清单渲染 ---------------- */
  function initSources() {
    const box = $('#srclist');
    if (!box || !window.SOURCES) return;
    const groups = window.SOURCES;
    const q = ($('#srchq') || {}).value || '';
    let h = '';
    let total = 0;
    groups.forEach(g => {
      const items = g.items.filter(u => !q || (u + ' ' + (g.name + ' ' + g.items.join(' ')).toLowerCase()).indexOf(q.toLowerCase()) >= 0);
      if (!items.length) return;
      total += items.length;
      h += '<div class="srcgroup"><h4>' + g.name + ' <span style="color:#6c7f9c;font-weight:400">(' + items.length + ')</span></h4><ul>';
      items.forEach(u => { h += '<li><a href="' + u + '" target="_blank" rel="noopener">' + u.replace(/^https?:\/\//, '').replace(/\/$/, '') + '</a></li>'; });
      h += '</ul></div>';
    });
    box.innerHTML = h;
    const c = $('#srccount');
    if (c) c.textContent = total;
    const si = $('#srchq');
    if (si) si.addEventListener('input', initSources);
    $$('.srcgroup > h4').forEach(hh => hh.addEventListener('click', () => {
      const ul = hh.nextElementSibling; if (ul) ul.style.display = ul.style.display === 'none' ? '' : 'none';
    }));
  }

  document.addEventListener('DOMContentLoaded', function () {
    initTcpDemo();
    initTableFilter();
    initScrollSpy();
    initSources();
  });
})();
