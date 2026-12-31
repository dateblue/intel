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
let fec, probes
function sample(n) {
  return {delivered_rx:n,submitted_tx:n/2,verified_40ms:n?1:0,verified_40ms_bytes:n?1024:0,
    cc_forward_queued:2,cc_return_queued:3,cc_consumer_busy:0}
}
vm.runInNewContext(source, {
  document, AbortController, performance:{now:()=>now}, localStorage:{getItem:()=>null},
  setTimeout(fn,ms) {assert.equal(ms,3000);tick=fn}, clearTimeout() {tick=undefined},
  async fetch(url,options) {
    assert.equal(url,'/sb/transport')
    assert.equal(options.mode,'same-origin')
    return {ok:true, status:200, json:async()=>({peers:[],fec,probes})}
  }
})
async function run() {
  const speed = () => rows.find(row=>row[0]==='接收交付 / 发送提交')?.[1]
  const update = async (ms,data) => {now+=ms;fec=data;await tick()}
  fec=sample(0)
  buttons['#open'].onclick()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(speed(),undefined)
  await update(4000,sample(4000000))
  assert.equal(speed(),'8.00 / 4.00 Mbps')
  assert.ok(rows.some(row=>row[1]==='1 块 · 1.0 KiB'))
  await update(3000,sample(0))
  assert.equal(speed(),undefined)
  await update(12000,sample(8000000))
  assert.equal(speed(),undefined)
  await update(3000,{})
  assert.equal(speed(),undefined)
  assert.ok(rows.some(row=>row[0]==='本进程累计 · 全部节点'))
  probes = [
    {node:'loop-xhttp',status:'timeout',stage:'http',connect_ms:75,tls_ms:0,http_ms:4926,total_ms:5001,age_s:2},
    {node:'loop-direct',status:'ok',stage:'http',connect_ms:9,tls_ms:37,http_ms:12,total_ms:58,age_s:3},
    {node:'loop-udp',status:'failed',stage:'connect',connect_ms:812,tls_ms:0,http_ms:0,total_ms:812,age_s:1}
  ]
  await update(3000,{})
  assert.ok(rows.some(([node,value])=>node==='loop-xhttp' && value==='HTTP超时 · 5001 ms'))
  assert.ok(rows.some(([text])=>text==='建连 75 / HTTP 4926 ms · 2 秒前'))
  assert.ok(rows.some(([text])=>text==='建连 9 / 目标 TLS 37 / HTTP 12 ms · 3 秒前'))
  assert.ok(rows.some(([node,value])=>node==='loop-udp' && value==='建连失败 · 812 ms'))
  probes = []
  await update(3000,{})
  assert.ok(!rows.some(([node])=>node==='loop-xhttp'))
  buttons['#close'].onclick()
  assert.equal(tick,undefined)
  assert.equal(rows.length,0)
  console.log('PASS panel probe stages, rates, confirmed blocks, reset, background, legacy, close')
}
run().catch(err=>{console.error(err);process.exitCode=1})
