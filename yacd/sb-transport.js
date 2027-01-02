// SB-Rust transport view. Same-origin only. Never pass a token through a URL.
(() => {
  const host = document.createElement('div')
  const root = host.attachShadow({mode:'closed'})
  root.innerHTML = '<style>button{cursor:pointer;color:inherit;font:inherit;border:1px solid #82939b80;border-radius:12px;padding:6px 11px;background:#193541;color:#f6fbff}#open{position:fixed;bottom:calc(12px + env(safe-area-inset-bottom));right:12px;font:13px system-ui;z-index:950}dialog{width:min(90vw,430px);box-sizing:border-box;background:#10262e;color:#eaf9fc;font:14px/1.55 system-ui;border:0;border-radius:18px;padding:20px;max-height:84vh}dialog::backdrop{background:#132d3c66}h2{margin:2px 0;font-size:18px}h3{font-size:13px;color:#90e3d0;margin:20px 0 6px}small{color:#afc4cf;display:block;line-height:1.6;overflow-wrap:anywhere}#close{float:right}p{display:flex;justify-content:space-between;gap:12px;margin:0;padding:7px 0;border-bottom:1px solid #ffffff19;overflow-wrap:anywhere}b{flex-shrink:0;font-variant-numeric:tabular-nums}</style><button id="open" title="查看节点地址族、测速阶段和 XMUX 复用情况">链路 · XMUX</button><dialog><button id="close">关闭</button><h2>SB-Rust 链路</h2><small>当前控制器 · 每 3 秒刷新</small><section></section></dialog>'
  document.body.appendChild(host)
  const pane = root.querySelector('dialog')
  const view = root.querySelector('section')
  let timer, request, previous, previousEdges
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
  function edgePanel(all) {
    if (!Array.isArray(all) || !all.length) {
      previousEdges = undefined
      return
    }
    const now = performance.now(), last = previousEdges
    const elapsed = last ? now - last.now : 0
    previousEdges = {now, rows:new Map(all.map(e=>[e.id,e]))}
    const nodes = new Map()
    for (const e of all) {
      if (!Number.isSafeInteger(e.slot) || !Number.isSafeInteger(e.down) || !Number.isSafeInteger(e.up)) continue
      if (!nodes.has(e.node)) nodes.set(e.node, new Map())
      const slots = nodes.get(e.node)
      if (!slots.has(e.slot)) slots.set(e.slot,{rx:0,tx:0,down:0,up:0,errors:0,cooling:false,slow:false,primary:0,family:e.family,valid:true})
      const slot = slots.get(e.slot)
      const before = last?.rows.get(e.id)
      if (!before || before.node !== e.node || before.slot !== e.slot || elapsed < 500 || elapsed > 10000 ||
          before.down > e.down || before.up > e.up) slot.valid = false
      else { slot.rx += e.down - before.down; slot.tx += e.up - before.up }
      slot.down += e.down
      slot.up += e.up
      slot.errors += e.failures
      slot.cooling ||= e.cooling
      slot.slow ||= e.slow
      if (Number.isSafeInteger(e.primary)) slot.primary += e.primary
    }
    for (const [node,slots] of nodes) {
      line('h3',node+' · CDN 分片流量')
      const rows = [...slots.entries()].sort((a,b)=>a[0]-b[0])
      const comparable = rows.every(([,s])=>s.valid)
      const rx = rows.reduce((sum,[,s])=>sum+s.rx,0)
      const down = rows.reduce((sum,[,s])=>sum+s.down,0)
      const mbps = n => n * 8 / elapsed / 1000
      const speed = n => n && mbps(n) < .01 ? '<0.01' : mbps(n).toFixed(2)
      const pct = (part,total) => part && part*100 < total*.01 ? '<0.01%' : (100*part/total).toFixed(2)+'%'
      for (const [i,s] of rows) {
        const family = ['IPv4','IPv6'].includes(s.family) ? ' · '+s.family : ''
        line('p','配置 IP #'+i+family+(s.cooling ? ' · 冷却中' : s.slow ? ' · 近期积压' : ''),
          s.valid ? speed(s.rx)+' / '+speed(s.tx)+' Mbps' : '采样中')
        line('small','累计 '+bytes(s.down)+' / '+bytes(s.up)+(family ? ' · 首路建成 '+s.primary+' 次' : '')+' · 异常 '+s.errors+' 次')
        const shares = []
        if (down) shares.push('累计下载占比 '+pct(s.down,down))
        if (comparable && rx) {
          const span = '近 '+(elapsed/1000).toFixed(1)+' 秒'
          // A few late bytes on an idle node can otherwise look like 100% of a busy link.
          shares.push(span+(mbps(rx) < .01 ? '下载 '+bytes(s.rx) : '下载占比 '+pct(s.rx,rx)))
        }
        if (shares.length) line('small',shares.join(' · '))
      }
      line('small','编号按 cdn_ips 配置顺序。首路建成含测速和单路回退。下载占比仅计首次收到的分片。累计值覆盖当前网络下多个会话。近期合计下载低于 0.01 Mbps 时显示字节数，空闲时省略近期占比。')
    }
  }
  function deliveryPanel(all) {
    const rate = n => (n / 1e6).toFixed(2)+' Mbps'
    const trend = n => (n > 0 ? '+' : '')+(n / 1000).toFixed(1)+' ms'
    if (!Array.isArray(all) || !all.length) return
    const live = d => d.up.live || d.down.live
    for (const path of all.slice().sort((a,b) => live(b)-live(a))) {
      const c = path.counters
      const mode = path.transport || (path.edge ? 'CDN' : '直连')
      line('h3',path.node+' · '+mode+(path.v6 ? ' · IPv6' : ' · IPv4'))
      line('p','协商成功 / 热开流',c.flows+' / '+c.early)
      if (c.repair_sessions != null) {
        line('p','纠错会话 / R7 分组反馈',c.repair_sessions+' / '+c.r7_joined)
        line('p','校验发送 / 接收',bytes(c.xor_sent_bytes)+' / '+bytes(c.xor_received_bytes))
        line('p','提前重建 / 领先 ≥10 ms',bytes(c.early_bytes)+' / '+c.confirmed_10ms+' 次')
        line('p','共同排队暂停次数',c.common_veto)
      }
      line('p','反馈发出 / 收到',c.sent+' / '+c.received)
      for (const [name,d] of [['下载',path.down],['上传',path.up]]) {
        const speed = d.live && d.bps ? rate(d.bps) : (d.live ? '采样中' : '暂无近期样本')
        line('p',name+'交付',speed)
        if (!d.samples) continue
        if (d.live) {
          line('p',name+'间隔变化',trend(d.queue_us))
          if (name === '上传') line('p','反馈回程变化',trend(d.reverse_us))
        }
        if (d.comparisons) {
          line('p',name+'上次扩容净增估计',rate(d.gain_bps))
          line('small','可比窗口 '+d.comparisons+' 次，共同排队迹象 '+d.common+' 次')
        }
        const policy = d.limit ? '建议大流连接数 '+d.limit : '常规分配'
        line('small',name+'有效采样 '+d.samples+' 次，排队降载信号 '+d.pressure+' 次。'+policy+(d.hot ? '，近期有高速记录' : ''))
      }
      line('p','本端短流让行 / 节奏等待',c.short+' / '+c.paced)
      if (c.peer_paced != null) line('p','对端节奏等待标记',c.peer_paced)
      line('p','本端突发恢复 / 跳过采样',c.burst+' / '+c.skipped)
    }
    line('small','以上按当前出口和节点统计。交付按有效采样窗口估算，间隔变化包含调度和缓冲。无可比窗口时不判断扩容收益。')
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
      const {peers, delivery, xmux:m, cdn_xmux:c, cdn_edges:edges, quic_attempts:attempts = [], probes = []} = await reply.json()
      if (signal.aborted) return
      view.replaceChildren()
      recent(m)
      deliveryPanel(delivery)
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
        edgePanel(edges)
        if (Array.isArray(edges) && edges.length && !c.stripe_up_1 && !c.stripe_down_1) {
          line('small','暂未记录分片。单栈网络、单路回退和 UDP 业务可正常使用单路。双路需客户端与 VPS 同时启用 XMUX。')
        }
        if (Number.isSafeInteger(c.stripe_dual) && (c.stripe_up_1 || c.stripe_down_1 || c.stripe_failed)) {
          line('h3','CDN · 单流分片')
          line('p','第二路接入',c.stripe_dual+' 次')
          if (Number.isSafeInteger(c.stripe_pair_sessions)) {
            line('p','已协商双路保护 / 首路断开后接管',c.stripe_pair_sessions+' / '+c.stripe_takeover)
          }
          for (let i=1;i<=2;i++) {
            const down = c['stripe_down_'+i], up = c['stripe_up_'+i]
            if (down || up) line('p','第 '+i+' 路下载 / 上传',bytes(down)+' / '+bytes(up))
          }
          if (Number.isSafeInteger(c.stripe_disconnected)) {
            line('p','第二路接入失败 / 通道断开',c.stripe_open_failed+' / '+c.stripe_disconnected)
            line('p','上传暂停分流 / 重新试用',c.stripe_narrow+' / '+c.stripe_reprobe)
            line('p','上传主力切换 / 补发',c.stripe_switch+' / '+bytes(c.stripe_rescue_bytes))
            if (c.stripe_feedback_sessions) {
              line('p','已协商 VPS 反馈',c.stripe_feedback_sessions+' 次')
              line('p','下载暂停分流 / 重新试用',c.stripe_remote_narrow+' / '+c.stripe_remote_reprobe)
              line('p','下载主力切换 / 补发',c.stripe_remote_switch+' / '+bytes(c.stripe_remote_rescue_bytes))
            } else line('small','尚未协商 VPS 下载调度反馈。')
          } else {
            line('p','辅路异常 / 本端缩路',c.stripe_failed+' / '+c.stripe_narrow)
            line('p','本端补发',bytes(c.stripe_rescue_bytes))
          }
          line('small','全部节点累计。通道按会话分配编号，与配置 IP 编号可能不同。下载只计首次收到的分片，上传按发送分配统计。补发表示调度器重发的数据量。')
        }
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
  pane.onclose=()=>{clearTimeout(timer);request?.abort();previous=previousEdges=undefined;view.replaceChildren()}
})()
