package net.sbx.rust;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

public final class VpnSessionTest {
    private static void expect(boolean ok){
        if(!ok)throw new AssertionError("unexpected VPN session state");
    }
    public static void main(String[] args) throws Exception {
        VpnSession s=new VpnSession();
        AtomicInteger requests=new AtomicInteger();
        expect(!s.stop(0) && !s.attach(0) && !s.finish(0));
        long first=s.begin();
        expect(first!=0 && s.begin()==0);
        // Stop before Android even dispatches onStartCommand.
        expect(s.stop(first) && s.stopping());
        expect(s.attach(first) && !s.attach(first));
        expect(s.finish(first) && !s.stopping() && s.id()==0);
        long second=s.begin();
        expect(s.attach(second));
        // Stop between OS TUN creation and preparation of the native token.
        expect(s.stop(second));
        s.prepared(second,requests::incrementAndGet);
        expect(requests.get()==1 && !s.stop(second) && s.begin()==0);
        expect(s.finish(second) && !s.finish(second));
        long third=s.begin();
        expect(s.attach(third));
        s.prepared(third,requests::incrementAndGet);
        // A stale notification and stale completion must not affect a new VPN.
        expect(!s.stop(first) && !s.finish(second) && !s.stopping());
        expect(s.stop(third) && !s.stop(third) && requests.get()==2);
        expect(s.finish(third));
        // Startup failure without an OS TUN must release the slot.
        long fourth=s.begin();
        expect(s.finish(fourth) && s.id()==0);
        // The UI and Android can revoke the same session concurrently.
        for(int i=0;i<64;i++){
            final long id=s.begin();expect(id!=0 && s.attach(id));
            final CountDownLatch gate=new CountDownLatch(1);
            Thread stop=new Thread(()->{
                try{gate.await();}catch(InterruptedException e){throw new AssertionError(e);}
                s.stop(id);
            });
            stop.start();gate.countDown();s.prepared(id,requests::incrementAndGet);
            s.stop(id);stop.join();
            expect(s.stopping() && requests.get()==3+i && s.finish(id));
        }
        System.out.println("PASS VPN lifecycle: early stop, shutdown, stale IDs, failure and 64 cancellation races");
    }
}
