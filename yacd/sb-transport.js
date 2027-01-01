// SB-Rust transport view. Same-origin only. Never pass a token through a URL.
(() => {
  const host = document.createElement('div')
  const root = host.attachShadow({mode:'closed'})
  root.innerHTML = '<style>button{cursor:pointer;color:inherit;font:inherit;border:1px solid #82939b80;border-radius:12px;padding:6px 11px;background:#193541;color:#f6fbff}#open{position:fixed;bottom:calc(12px + env(safe-area-inset-bottom));right:12px;font:13px system-ui;z-index:950}dialog{width:min(90vw,430px);box-sizing:border-box;background:#10262e;color:#eaf9fc;font:14px/1.55 system-ui;border:0;border-radius:18px;padding:20px;max-height:84vh}dialog::backdrop{background:#132d3c66}h2{margin:2px 0;font-size:18px}h3{font-size:13px;color:#90e3d0;margin:20px 0 6px}small{color:#afc4cf;display:block;line-height:1.6;overflow-wrap:anywhere}#close{float:right}p{display:flex;justify-content:space-between;gap:12px;margin:0;padding:7px 0;border-bottom:1px solid #ffffff19;overflow-wrap:anywhere}b{flex-shrink:0;font-variant-numeric:tabular-nums}</style><button id="open" title="查看节点地址族、测速阶段和 XMUX 复用情况">链路 · XMUX</button><dialog><button id="close">关闭</button><h2>SB-Rust 链路</h2><small>当前控制器 · 每 3 秒刷新</small><section></section></dialog>'
  document.body.appendChild(host)
  const pane = root.querySelector('dialog')
  const view = root.querySelector('section')
  let timer, request, previous
  function recent(m) {
    line('h3','XMUX · 本机全部直连节点')
    const fields = ['posted_tx','read_rx','tcp_opened','posts','reused','pool_waits','header_timeouts']
    if (!m || !fields.every(k => Number.isSafeInteger(m[k]) && m[k] >= 0)) {
      line('small','当前控制器未提供 XMUX 统计')
      previous = undefined
      return
    }
    const now = performance.now(), last = previous
    previous = {now, m}
    line('p','当前 TCP / 处理中请求',m.tcp_live+' / '+m.in_flight)
    if (!last || now - last.now < 500 || now - last.now > 10000 || fields.some(k => m[k] < last.m[k])) {
      line('small','正在采样，约 3 秒后显示速率')
      return
    }
    const ms = now - last.now
    const delta = k => m[k] - last.m[k]
    const rate = k => (delta(k) * 8 / ms / 1000).toFixed(2)
    line('p','下载 / 上传',rate('read_rx')+' / '+rate('posted_tx')+' Mbps')
    line('p','新建 TCP / 成功请求',delta('tcp_opened')+' / '+delta('posts'))
    const done = delta('posts')
    const ratio = done > 0 && delta('reused') <= done ? (100 * delta('reused') / done).toFixed(0)+'%' : '—'
    line('p','复用比例',ratio)
    line('p','等候空位 / 响应头超时',delta('pool_waits')+' / '+delta('header_timeouts'))
    line('small','最近 '+(ms/1000).toFixed(1)+' 秒。速率按本机 H2 流读写字节统计，包含协议开销。复用指同一条 TCP 上首个成功请求之后的请求。')
  }
  function line(tag, label, value) {
    const row = document.createElement(tag)
    row.textContent = label
    if (value !== undefined) {
      const n = document.createElement('b')
      n.textContent = String(value)
      row.appendChild(n)
    }
    view.appendChild(row)
  }
  function bytes(n) {
    return n < 1024 ? n+' B' : n < 1048576 ? (n/1024).toFixed(1)+' KiB' : (n/1048576).toFixed(2)+' MiB'
  }
  async function refresh() {
    const headers = {}
    request = new AbortController()
    const signal = request.signal
    try {
      const app = JSON.parse(localStorage.getItem('yacd.haishan.me') || '{}')
      const config = app.clashAPIConfigs?.[app.selectedClashAPIConfigIndex ?? 0]
      if (config && new URL(config.baseURL, location.href).origin !== location.origin) {
        view.textContent = '请从所选控制器自身的 /ui/ 打开链路视图。'
        return
      }
      if (config?.secret) headers.Authorization = 'Bearer '+config.secret
      const reply = await fetch('/sb/transport',{headers,signal,mode:'same-origin',redirect:'error',cache:'no-store'})
      if (signal.aborted) return
      if (reply.status === 401) {
        view.textContent = '请先在 Yacd 中保存当前控制器的地址和密钥。'
        return
      }
      if (!reply.ok) throw Error()
      const {peers, xmux:m, cdn_xmux:c, quic_attempts:attempts = [], probes = []} = await reply.json()
      if (signal.aborted) return
      view.replaceChildren()
      recent(m)
      if (probes.length) {
        line('h3','节点测速 · 最近一次手动探测')
        const phases = {setup:'准备', connect:'建连', tls:'目标 TLS', http:'HTTP'}
        for (const p of probes) {
          const stage = phases[p.stage] || '探测'
          const state = p.status === 'ok' ? '成功' : stage+(p.status === 'timeout' ? '超时' : '失败')
          line('p',p.node,state+' · '+p.total_ms+' ms')
          const parts = ['建连 '+p.connect_ms]
          if (p.tls_ms || p.stage === 'tls') parts.push('目标 TLS '+p.tls_ms)
          if (p.stage === 'http') parts.push('HTTP '+p.http_ms)
          line('small',parts.join(' / ')+' ms · '+p.age_s+' 秒前')
        }
        line('small','总耗时从开始探测算起。建连可能复用隧道，HTTP 包含经节点等待测速站响应的时间。')
      }
      line('h3','客户端到 VPS · 最近成功的传输')
      if (!peers.length) line('small','还没有本网络下的成功记录')
      for (const p of peers) line('p',p.node,p.family+' · '+p.age_s+' 秒前')
      if (attempts.length) {
        line('h3','HY2 / TUIC · 域名节点最近建连')
        const labels = {pending:'进行中', ready:'建连成功', failed:'失败', timeout:'超时', cancelled:'被取消'}
        for (const a of attempts) {
          const family = a.switch_ms == null ? (a.first || '尚未尝试地址')
            : a.first+' → '+a.last+'（第 '+a.switch_ms+' ms）'
          line('p',a.node,labels[a.state] || '未知')
          line('small',family+' · 耗时 '+a.elapsed_ms+' ms · '+a.age_s+' 秒前开始')
        }
        line('small','记录新建连接的尝试，不含复用和后台复查。尝试地址不代表收到回包。')
      }
      if (c && Number.isSafeInteger(c.sessions) && (c.sessions || c.active || c.h2_opened || c.h3_opened)) {
        line('h3','CDN · XMUX')
        line('p','新建 H2 / H3',c.h2_opened+' / '+c.h3_opened)
        line('p','当前会话 / 累计建立',c.active+' / '+c.sessions)
        line('p','复用边缘连接',c.reused+' 次')
        line('p','下载 / 上传',bytes(c.rx)+' / '+bytes(c.tx))
        line('small','客户端到 CDN 边缘的连接。每条会话单独认证，流量按本端会话统计。')
      }
      if (m && Number.isSafeInteger(m.posts)) {
        line('h3','XMUX · 本进程累计')
        line('p','成功请求 / 复用请求',m.posts+' / '+m.reused)
        line('p','新建 TCP / 扩充连接池',m.tcp_opened+' / '+m.expanded)
        if (Number.isSafeInteger(m.prepared)) line('p','忙时预建就绪',m.prepared+' 次')
        line('p','避开繁忙连接 / 等候空位',m.busy_avoided+' / '+m.pool_waits)
        line('p','大流量下载 / 上传',m.bulk_downloads+' / '+m.bulk_uploads)
        line('p','首包探测 / 响应头超时',m.first_checks+' / '+m.header_timeouts)
        line('p','建连重试 / 响应前流重置',m.header_retries+' / '+m.stream_resets)
        line('p','下载 / 上传',bytes(m.read_rx)+' / '+bytes(m.posted_tx))
        line('small','只统计客户端 XMUX。含独立的 UDP 转发池。当前 TCP 数含空闲及正在退出的连接。大流量按单个请求每个方向达到 64 KiB 计一次。')
      }
    } catch {
      if (!signal.aborted) view.textContent='当前控制器暂时不可用，稍后自动重试。'
    } finally {
      if (pane.open && !signal.aborted) timer=setTimeout(refresh,3000)
    }
  }
  root.querySelector('#open').onclick=()=>{pane.showModal();refresh()}
  root.querySelector('#close').onclick=()=>pane.close()
  pane.onclose=()=>{clearTimeout(timer);request?.abort();previous=undefined;view.replaceChildren()}
})()
