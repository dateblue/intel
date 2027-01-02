"""Optional H3-to-H2 loopback edge for cdn_xmux.py --h3.
Always binds loopback. Only forwards to the temporary local test origin.
Requires aioquic and httpx[http2]. No production credentials or remote servers.
"""
import asyncio
import contextlib
from concurrent.futures import Future
from types import SimpleNamespace
import ssl
import threading

import loopback as lb


@contextlib.contextmanager
def edge(port, bind=lb.H, edge_port=None, limit=None):
    import ipaddress
    assert ipaddress.ip_address(bind).is_loopback
    import httpx
    from aioquic.asyncio import serve, QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ProtocolNegotiated, StreamReset, StopSendingReceived, ConnectionTerminated

    target = SimpleNamespace(port=edge_port or lb.port(udp=True), accepted=[], sent=0)
    started = Future()

    class Protocol(QuicConnectionProtocol):
        h3 = None

        def quic_event_received(self, event):
            if isinstance(event, ProtocolNegotiated):
                self.h3 = H3Connection(self._quic)
                self.data = {}
                self.jobs = {}
                target.accepted.append(1)
            if self.h3 is None:
                return
            if isinstance(event, ConnectionTerminated):
                for job in self.jobs.values():
                    job.cancel()
                return
            if isinstance(event, (StreamReset, StopSendingReceived)):
                self.data.pop(event.stream_id, None)
                job = self.jobs.get(event.stream_id)
                if job:
                    job.cancel()
            for item in self.h3.handle_event(event):
                if isinstance(item, HeadersReceived):
                    self.data[item.stream_id] = (dict(item.headers),bytearray())
                elif isinstance(item, DataReceived):
                    # A cancelled upload can have queued DATA after reset.
                    if item.stream_id not in self.data:
                        continue
                    self.data[item.stream_id][1].extend(item.data)
                else:
                    continue
                if item.stream_ended:
                    idx = item.stream_id
                    fields, body = self.data.pop(idx)
                    self.jobs[idx] = asyncio.create_task(self.forward(idx,fields,bytes(body)))

        async def forward(self, idx, fields, payload):
            headers = {k:v for k,v in fields.items() if k.startswith(b"x-sbxhttp-") or k==b"content-type"}
            path = fields[b":path"].decode("ascii")
            try:
                assert path.startswith("/sbx-") and not path.startswith("//")
                # GETs and uploads can hit different origin sockets. Give
                # long-running GETs independent readers so one pending H2
                # response cannot prevent a POST from completing.
                async with contextlib.AsyncExitStack() as stack:
                    client = self.client
                    if fields[b":method"] == b"GET":
                        client = await stack.enter_async_context(httpx.AsyncClient(
                            http2=True,verify=self.tls,trust_env=False,timeout=40))
                    res = await stack.enter_async_context(client.stream(fields[b":method"].decode("ascii"),
                            f"https://localhost:{port}{path}",headers=headers,content=payload))
                    assert res.http_version == "HTTP/2"
                    out = [(b":status",str(res.status_code).encode())]
                    out.extend((k,v) for k,v in res.headers.raw if k.startswith(b"x-sbxhttp-") or k==b"content-type")
                    self.h3.send_headers(idx,out)
                    self.transmit()
                    async for chunk in res.aiter_raw():
                        if limit:
                            await asyncio.sleep(len(chunk)/limit)
                        target.sent += len(chunk)
                        self.h3.send_data(idx,chunk,end_stream=False)
                        self.transmit()
                    self.h3.send_data(idx,b"",end_stream=True)
                    self.transmit()
            except (ConnectionError, httpx.RequestError, ValueError) as exc:
                print("test edge", fields[b":method"], idx, type(exc).__name__, str(exc)[:128], flush=True)
                self._quic.reset_stream(idx,0x10c)
                self.transmit()
            finally:
                self.jobs.pop(idx,None)

    async def run():
        cfg = QuicConfiguration(is_client=False,alpn_protocols=H3_ALPN)
        cfg.load_cert_chain("leaf.pem","leaf.key")
        tls = ssl.create_default_context(cafile="ca.pem")
        async with httpx.AsyncClient(http2=True,verify=tls,trust_env=False,timeout=18) as client:
            Protocol.client = client
            Protocol.tls = tls
            api = await serve(bind,target.port,configuration=cfg,create_protocol=Protocol)
            stop = asyncio.Event()
            started.set_result((asyncio.get_running_loop(),stop))
            try:
                await stop.wait()
            finally:
                api.close()

    def run_thread():
        try:
            asyncio.run(run())
        except Exception as e:
            if not started.done():
                started.set_exception(e)
            else:
                raise
    worker = threading.Thread(target=run_thread,daemon=True)
    worker.start()
    loop,stop = started.result(8)
    try:
        yield target
    finally:
        loop.call_soon_threadsafe(stop.set)
        worker.join(5)
