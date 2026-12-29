// SB-Rust transport view. Same-origin only. Never pass a token through a URL.
(() => {
  const host = document.createElement('div')
  const root = host.attachShadow({mode:'closed'})
  root.innerHTML = '<style>button{cursor:pointer;color:inherit;font:inherit;border:1px solid #82939b80;border-radius:12px;padding:6px 11px;background:#193541;color:#f6fbff}#open{position:fixed;bottom:calc(12px + env(safe-area-inset-bottom));right:12px;font:13px system-ui;z-index:950}dialog{width:min(90vw,430px);box-sizing:border-box;background:#10262e;color:#eaf9fc;font:14px/1.55 system-ui;border:0;border-radius:18px;padding:20px;max-height:84vh}dialog::backdrop{background:#132d3c66}h2{margin:2px 0;font-size:18px}h3{font-size:13px;color:#90e3d0;margin:20px 0 6px}small{color:#afc4cf;display:block;line-height:1.6;overflow-wrap:anywhere}#close{float:right}p{display:flex;justify-content:space-between;gap:12px;margin:0;padding:7px 0;border-bottom:1px solid #ffffff19;overflow-wrap:anywhere}b{flex-shrink:0;font-variant-numeric:tabular-nums}</style><button id="open" title="查看客户端连接 VPS 的地址族与纠错统计">链路 · FEC</button><dialog><button id="close">关闭</button><h2>SB-Rust 链路</h2><small>当前控制器 · 每 3 秒刷新</small><section></section></dialog>'
  document.body.appendChild(host)
  const pane = root.querySelector('dialog')
  const view = root.querySelector('section')
  let timer, request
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
      const {peers, fec:f, quic_attempts:attempts = []} = await reply.json()
      if (signal.aborted) return
      view.replaceChildren()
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
      line('small','按应用分块统计。XOR 片可能替代原片，重建次数不能换算成 TCP 丢包率。')
    } catch {
      if (!signal.aborted) view.textContent='当前控制器暂时不可用，稍后自动重试。'
    } finally {
      if (pane.open && !signal.aborted) timer=setTimeout(refresh,3000)
    }
  }
  root.querySelector('#open').onclick=()=>{pane.showModal();refresh()}
  root.querySelector('#close').onclick=()=>pane.close()
  pane.onclose=()=>{clearTimeout(timer);request?.abort();view.replaceChildren()}
})()
