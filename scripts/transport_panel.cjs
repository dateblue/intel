// Run the shipped panel with synthetic counters. No browser or network needed.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const source = fs.readFileSync(path.join(__dirname, '../yacd/sb-transport.js'), 'utf8')
const rows = []
const buttons = { '#open': {}, '#close': {} }
const pane = { showModal() { this.open = true }, close() { this.open = false; this.onclose() } }
const section = {
  replaceChildren() { rows.length = 0 },
  appendChild(el) { rows.push([el.textContent, el.value]) }
}
const root = { querySelector(id) { return id === 'dialog' ? pane : id === 'section' ? section : buttons[id] } }
const document = {
  body: { appendChild() {} },
  createElement() {
    return {attachShadow: () => root, appendChild(el) { this.value = el.textContent }}
  }
}
let now = 0
let tick
let xmux, probes, delivery
function sample(n) {
  return {read_rx:n,posted_tx:n/2,tcp_opened:n?1:0,tcp_live:1,posts:n?4:0,reused:n?3:0,
    in_flight:2,expanded:0,prepared:2,busy_avoided:0,pool_waits:2,header_retries:0,first_checks:0,
    header_timeouts:0,stream_resets:0,bulk_uploads:0,bulk_downloads:0}
}
vm.runInNewContext(source, {
  document, AbortController, performance:{now:()=>now}, localStorage:{getItem:()=>null},
  setTimeout(fn,ms) {assert.equal(ms,3000);tick=fn}, clearTimeout() {tick=undefined},
  async fetch(url,options) {
    assert.equal(url,'/sb/transport')
    assert.equal(options.mode,'same-origin')
    return {ok:true, status:200, json:async()=>({peers:[],xmux,probes,delivery,cdn_xmux:{sessions:9,active:2,h2_opened:3,h3_opened:1,ws_opened:2,reused:5,tx:200,rx:400}})}
  }
})
async function run() {
  const speed = () => rows.find(row=>row[0]==='下载 / 上传' && row[1].includes('Mbps'))?.[1]
  const update = async (ms,data) => {now+=ms;xmux=data;await tick()}
  xmux=sample(0)
  buttons['#open'].onclick()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(speed(),undefined)
  await update(4000,sample(4000000))
  assert.equal(speed(),'8.00 / 4.00 Mbps')
  assert.ok(rows.some(row=>row[0]==='新建 H2 / H3' && row[1]==='3 / 1'))
  assert.ok(rows.some(row=>row[0]==='复用边缘连接' && row[1]==='5 次'))
  assert.ok(rows.some(row=>row[0]==='忙时预建就绪' && row[1]==='2 次'))
  assert.ok(rows.some(row=>row[0]==='复用比例' && row[1]==='75%'))
  await update(3000,sample(0))
  assert.equal(speed(),undefined)
  await update(12000,sample(8000000))
  assert.equal(speed(),undefined)
  await update(3000,{})
  assert.equal(speed(),undefined)
  assert.ok(rows.some(row=>row[0]==='当前控制器未提供 XMUX 统计'))
  probes = [
    {node:'edge',status:'ok',stage:'http',connect_ms:5333,tls_ms:0,http_ms:12,total_ms:5345,age_s:1,
     cdn:[{protocol:'ws',stage:'get',reused:true,status:'timeout',phases:[['get',5000]]},
          {protocol:'ws',stage:'enc',isolated:true,status:'ok',phases:[['tls',112],['enc',221]]}]},
    {node:'loop-xhttp',status:'timeout',stage:'http',connect_ms:75,tls_ms:0,http_ms:4926,total_ms:5001,age_s:2},
    {node:'loop-direct',status:'ok',stage:'http',connect_ms:9,tls_ms:37,http_ms:12,total_ms:58,age_s:3},
    {node:'loop-udp',status:'failed',stage:'connect',connect_ms:812,tls_ms:0,http_ms:0,total_ms:812,age_s:1}
  ]
  await update(3000,{})
  assert.ok(rows.some(([node,value])=>node==='loop-xhttp' && value==='HTTP超时 · 5001 ms'))
  assert.ok(rows.some(([text])=>text==='建连 75 / HTTP 4926 ms · 2 秒前'))
  assert.ok(rows.some(([text])=>text==='建连 9 / 目标 TLS 37 / HTTP 12 ms · 3 秒前'))
  assert.ok(rows.some(([node,value])=>node==='loop-udp' && value==='建连失败 · 812 ms'))
  assert.ok(rows.some(([k,v])=>k==='新建全双工 WSS' && v==='2'))
  assert.ok(rows.some(([k])=>k.includes('复用初测 WS · 响应头超时')))
  assert.ok(rows.some(([k])=>k.includes('独立复测 WS · 隧道已建立') && k.includes('边缘 TLS 112 ms')))
  probes = []
  await update(3000,{})
  assert.ok(!rows.some(([node])=>node==='loop-xhttp'))
  const down={samples:6,live:1,bps:275500000,queue_us:-1600,pressure:0,comparisons:3,gain_bps:-8250000,limit:1,common:2}
  delivery=[{node:'sg-loop',transport:'CDN H3',edge:true,v6:true,up:{live:0,samples:0},down,
    counters:{flows:10,sent:20,received:2,early:0,short:1,paced:0,burst:2,skipped:4}}]
  await update(3000,sample(4500000))
  assert.ok(rows.some(([label])=>label==='sg-loop · CDN H3 · IPv6'))
  assert.ok(rows.some(([k,v])=>k==='下载交付' && v==='275.50 Mbps'))
  assert.ok(rows.some(([k,v])=>k==='下载间隔变化' && v==='-1.6 ms'))
  assert.ok(rows.some(([k,v])=>k==='下载上次扩容净增估计' && v==='-8.25 Mbps'))
  assert.ok(rows.some(([k,v])=>k==='上传交付' && v==='暂无近期样本'))
  delivery[0].counters = {...delivery[0].counters,repair_sessions:5,r7_joined:3,xor_sent_bytes:4500,xor_received_bytes:9250,early_bytes:4096,confirmed_10ms:2,common_veto:4}
  await update(3000,sample(4500000))
  assert.ok(rows.some(([k,v])=>k==='纠错会话 / R7 分组反馈' && v==='5 / 3'))
  assert.ok(rows.some(([k,v])=>k==='提前重建 / 领先 ≥10 ms' && v.endsWith('2 次')))
  delivery=[]
  await update(3000,sample(4500000))
  assert.ok(!rows.some(([k])=>k==='下载交付'))
  buttons['#close'].onclick()
  assert.equal(tick,undefined)
  assert.equal(rows.length,0)
  console.log('PASS panel probe stages, rates, XMUX reuse, reset, background, legacy, close')
}
run().catch(err=>{console.error(err);process.exitCode=1})
