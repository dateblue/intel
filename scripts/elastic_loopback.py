"""Pause the original TCP BEFORE a promotion. The only target stays open."""
import contextlib
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import threading
from unittest.mock import patch
import auto_loopback as auto
import loopback as lb
import mux_loopback as mux
import repair_loopback as repair


def test(client,server,vision,live):
    with contextlib.ExitStack() as stack:
        ctl,link,socks=repair.boot(stack,client,server,vision)
        target=mux.Listener(stack,mux.Target,tls=None,closed=0,finished=threading.Condition())
        s=stack.enter_context(mux.connect(socks,target,None))
        s.settimeout(7)
        mux.roundtrip(s,16015)
        assert len(link.accepted)==len(target.accepted)==1
        if live:
            time.sleep(.18)
            with ctl.lock:
                ctl.active=True
            data=os.urandom(49153)
            try:
                s.sendall(data)
                assert ctl.paused.wait(3)
                assert lb.read_exact(s,len(data))==data
                assert not ctl.resumed.is_set()
                assert len(link.accepted)==3 and len(target.accepted)==1
                assert 'SB-FEC solo rescued' in auto.trace()
                print('PASS rescued',len(data),'bytes sent while still solo, held %.0f ms, Vision'%(1000*(time.monotonic()-ctl.since)),vision,flush=True)
            finally:
                ctl.release.set()
            assert ctl.resumed.wait(2)
        mux.roundtrip(s,100009)
        assert len(target.accepted)==1
        s.shutdown(socket.SHUT_WR)
        assert s.recv(1)==b''
        if not live:
            assert len(link.accepted)==1
            print('PASS negotiated older auto peer, one transport, one target',flush=True)


if __name__=='__main__':
    exe=str(Path(sys.argv[1]).resolve())
    old=str(Path(sys.argv[2]).resolve()) if len(sys.argv)>2 else None
    with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp),patch.dict(os.environ,{'SB_TEST_TRACE':'1'}):
        lb.certs()
        try:
            for vision in (False,True):
                test(exe,exe,vision,True)
                if old:
                    test(exe,old,vision,False)
                    test(old,exe,vision,False)
        except Exception:
            for log in Path('.').glob('*.log'):
                print(log.name,log.read_text(errors='replace')[-1100:],file=sys.stderr)
            raise
