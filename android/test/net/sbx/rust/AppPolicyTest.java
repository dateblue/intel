package net.sbx.rust;

import java.util.*;

public final class AppPolicyTest {
    private static final String SELF="net.sbx.rust";
    private static final String APP="org.example.mail";
    static final class FakeBuilder implements AppPolicy.Target {
        final List<String> calls=new ArrayList<>();
        public void verify(String name) throws Exception {
            if(name.endsWith(".missing"))throw new NoSuchElementException();
        }
        public void allow(String name){
            if(name.equals(SELF))throw new AssertionError();
            calls.add("+"+name);
        }
        public void exclude(String name){calls.add("-"+name);}
    }
    private static void check(int mode, Set<String> selection, String... expected)throws Exception{
        FakeBuilder b=new FakeBuilder();
        new AppPolicy(mode,selection,SELF).configure(SELF,b);
        if(!b.calls.equals(Arrays.asList(expected)))throw new AssertionError(b.calls);
    }
    private static void reject(int mode, Set<String> selection)throws Exception{
        FakeBuilder b=new FakeBuilder();
        try{
            new AppPolicy(mode,selection,SELF).configure(SELF,b);
            throw new AssertionError("invalid selection accepted");
        }catch(IllegalArgumentException|NoSuchElementException expected){
            if(!b.calls.isEmpty())throw new AssertionError("partially configured builder");
        }
    }
    public static void main(String[] args)throws Exception{
        check(0,Set.of(APP),"-"+SELF);
        check(1,Set.of(APP),"+"+APP);
        check(2,Set.of(APP),"-"+SELF,"-"+APP);
        check(2,Collections.emptySet(),"-"+SELF);
        reject(1,Collections.emptySet());
        reject(1,Set.of(SELF));
        reject(1,Set.of(APP,"org.example.missing"));
        reject(2,Set.of(APP,"org.example.missing"));
        reject(3,Set.of(APP));
        System.out.println("PASS 9 application routing scenarios");
    }
}
