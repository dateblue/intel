// SB-Rust transport view. Same-origin only. Never pass a token through a URL.
(() => {
  const host = document.createElement('div')
  const root = host.attachShadow({mode:'closed'})
  root.innerHTML = '<style>button{cursor:pointer;color:inherit;font:inherit;border:1px solid #82939b80;border-radius:12px;padding:6px 11px;background:#193541;color:#f6fbff}#open{position:fixed;bottom:calc(12px + env(safe-area-inset-bottom));right:12px;font:13px system-ui;z-index:950}dialog{width:min(90vw,430px);box-sizing:border-box;background:#10262e;color:#eaf9fc;font:14px/1.55 system-ui;border:0;border-radius:18px;padding:20px;max-height:84vh}dialog::backdrop{background:#132d3c66}h2{margin:2px 0;font-size:18px}h3{font-size:13px;color:#90e3d0;margin:20px 0 6px}small{color:#afc4cf;display:block;line-height:1.6;overflow-wrap:anywhere}#close{float:right}p{display:flex;justify-content:space-between;gap:12px;margin:0;padding:7px 0;border-bottom:1px solid #ffffff19;overflow-wrap:anywhere}b{flex-shrink:0;font-variant-numeric:tabular-nums}</style><button id="open" title="查看客户端连接 VPS 的地址族与纠错统计">链路 · FEC</button><dialog><button id="close">关闭</button><h2>SB-Rust 链路</h2><small>当前控制器 · 每 3 秒刷新</small><section></section></dialog>'
  document.body.appendChild(host)
  const pane = root.querySelector('dialog')
  const view = root.querySelector('section')
  let timer, request, previous
  function recent(f) {
    const now = performance.now()
    const fields = ['delivered_rx','submitted_tx','verified_40ms','verified_40ms_bytes','cc_forward_queued','cc_return_queued','cc_consumer_busy']
    if (!fields.every(k => Number.isSafeInteger(f[k]) && f[k] >= 0)) {
      previous = undefined
      return
    }
    const last = previous
    previous = {now, f}
    line('h3','FEC 业务 · 全部节点最近一段')
    if (!last || now - last.now < 500 || now - last.now > 10000 || fields.some(k => f[k] < last.f[k])) {
      line('small','正在采样，约 3 秒后显示速率')
      return
    }
    const ms = now - last.now
    const delta = k => f[k] - last.f[k]
    const rate = k => (delta(k) * 8 / ms / 1000).toFixed(2)
    line('p','接收交付 / 发送提交',rate('delivered_rx')+' / '+rate('submitted_tx')+' Mbps')
    line('p','确认提前 ≥40 ms',delta('verified_40ms')+' 块 · '+bytes(delta('verified_40ms_bytes')))
    line('p','发送排队 / 反馈排队',delta('cc_forward_queued')+' / '+delta('cc_return_queued'))
    line('p','对端写入阻塞',delta('cc_consumer_busy')+' 次')
    line('small','最近 '+(ms/1000).toFixed(1)+' 秒。本端发送方向与反馈方向分别采样，发送提交不代表对端已收到。提前交付按整块计，无法据此推算节省的流量。')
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
      const {peers, fec:f, quic_attempts:attempts = [], probes = []} = await reply.json()
      if (signal.aborted) return
      view.replaceChildren()
      recent(f)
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
      line('h3','本进程累计 · 全部节点')
      line('p','动态会话 / 加路失败', f.live_opened+' / '+f.attach_failed)
      if (f.standby_ready !== undefined) {
        line('p','辅助路预热成功 / 失败', f.standby_ready+' / '+f.standby_failed)
        line('p','首块优先发送',f.cc_first_grants+' 次')
        line('small','预热指两条辅助路完成确认。首块优先只统计降载时实际跳过等待的业务。')
      }
      line('p','发送升档 / 退回单路', f.wide_tx+' / '+f.solo_tx)
      line('p','单路 / 分片发送', bytes(f.whole_bytes)+' / '+bytes(f.data_piece_bytes))
      line('p','XOR 片 / 按需补发',bytes(f.xor_piece_bytes)+' / '+bytes(f.repair_bytes))
      line('p','接收重建 / 升档前补回',bytes(f.reconstructed_bytes)+' / '+bytes(f.rescued_solo_bytes))
      line('p','按需补齐 / 确认提前 ≥40 ms', f.gap_fills+' / '+f.verified_40ms)
      if (f.cc_streams !== undefined) {
        line('h3','协同发送 · 本端累计')
        line('p','协商业务 / 发出反馈', f.cc_streams+' / '+f.cc_reports)
        line('p','对端确认交付 / 采样',bytes(f.cc_delivered)+' / '+f.cc_samples)
        line('p','共同降载 / 节奏等待',f.cc_backoffs+' / '+f.cc_paced)
        line('p','跳过的可选校验',bytes(f.cc_saved_parity))
      }
      if (f.cc_timed_reports !== undefined) {
        line('h3','方向判断与连接 · 本端累计')
        line('p','带到达时间的反馈',f.cc_timed_reports+' 次')
        line('p','发送排队 / 反馈排队',f.cc_forward_queued+' / '+f.cc_return_queued)
        line('p','对端写入阻塞',f.cc_consumer_busy+' 次')
        line('p','确认提前 ≥40 ms 的数据块',bytes(f.verified_40ms_bytes))
        line('p','交付反馈流量',bytes(f.cc_feedback_bytes))
        line('p','缓存额度不足 / 原片先到',f.cc_budget_skips+' / '+f.cc_probe_lost)
        line('p','首包探测 / 响应头超时退役',f.mux_first_checks+' / '+f.mux_retired_headers)
        line('small','下载时，发送排队判断在 VPS 端。方向采样反映排队变化，无法测量绝对单程延迟。')
      }
      line('small','按应用分块统计。XOR 片可能替代原片，重建次数不能换算成 TCP 丢包率。')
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
