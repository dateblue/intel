// Exercise the actual shipped thunk. No controller, browser or Internet needed.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const crypto = require('node:crypto')
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8')
const manifest = read('vendor/clash-lib/src/app/api/yacd-files.txt').split(/\r?\n/)
const sw = read('yacd/sw.js')
const js = 'assets/Proxies.16b46af4.js'
for (const asset of [js, 'assets/index.171f553a.js', 'assets/Proxies.3fa3509d.css']) {
  assert(manifest.includes(asset))
  const bytes = read('yacd/' + asset).replace(/\r\n/g, '\n')
  const hash = crypto.createHash('sha256').update(bytes).digest('hex').slice(0, 16)
  assert(sw.includes('"revision":"sb-probe-' + hash + '","url":"' + asset + '"'), asset)
}
const source = read('yacd/' + js)
const start = source.indexOf('const sbInFlight =')
const end = source.indexOf('function sbNodeCard(', start)
assert(start > 0 && end > start && source.includes('单独测速 '))
const requests = [], refreshes = []
let status = 200
const state = {
  controller: { baseURL: 'http://127.0.0.1:9999', secret: 'test-only' },
  target: 'https://example.org/test?a=1&b=2'
}
const api = vm.runInNewContext(source.slice(start, end) + '\n({sbCanProbe, sbSingleProbe})', {
  se: s => s.controller, sbTestURL: s => s.target, Le: c => c,
  sbAPI: c => ({url: c.baseURL, init: {headers: {Authorization: 'Bearer ' + c.secret}}}),
  fetch: async (url, init) => {
    requests.push({url, init})
    return {ok: status === 200, status}
  }
})
const probe = (name, provider) =>
  api.sbSingleProbe(name, provider)(c => refreshes.push(c), () => state)

async function check() {
  assert(api.sbCanProbe({type: 'Vless'}))
  for (const type of ['Selector', 'Reject', 'URLTest', 'Unknown']) assert(!api.sbCanProbe({type}))
  assert(!api.sbCanProbe({type: 'Group', all: []}))
  const name = '测试 ?#&'
  await Promise.all([probe(name), probe(name)])
  assert.equal(requests.length, 1)
  assert.equal(refreshes.length, 1)
  const {url, init} = requests[0]
  assert.equal(init.method, 'GET')
  assert.equal(init.redirect, 'error')
  assert.equal(init.headers.Authorization, 'Bearer test-only')
  assert(!url.includes(state.controller.secret))
  assert.equal(new URL(url).pathname, '/proxies/' + encodeURIComponent(name) + '/delay')
  assert.equal(new URL(url).searchParams.get('timeout'), '5000')
  assert.equal(new URL(url).searchParams.get('sb_cdn_ms'), '9000')
  assert.equal(new URL(url).searchParams.get('url'), state.target)
  status = 400
  await assert.rejects(probe(name), /Probe failed/)
  assert.equal(refreshes.length, 2)
  status = 200
  await probe(name)
  assert.equal(requests.length, 3)
  assert.equal(refreshes.length, 3)
  await probe('node', 'pool #')
  assert.equal(new URL(requests.at(-1).url).pathname, '/providers/proxies/pool%20%23/node/healthcheck')
  await assert.rejects(probe('..'), /Missing node/)
  const pending = probe('other')
  state.controller = {...state.controller}
  await pending
  assert.equal(refreshes.length, 4, 'stale response refreshed another controller')
  console.log('PASS built-in node probe, asset revisions, retry, provider, dedup and controller isolation')
}
check().catch(err => { console.error(err); process.exitCode = 1 })
