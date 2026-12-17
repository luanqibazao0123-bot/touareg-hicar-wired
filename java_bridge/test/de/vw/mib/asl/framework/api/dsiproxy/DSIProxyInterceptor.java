package de.vw.mib.asl.framework.api.dsiproxy;

/**
 * Test-only stub for VW MH2p P2878 DSIProxyInterceptor
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public interface DSIProxyInterceptor {
    boolean before(String serviceName, int instance, int methodIndex, Object[] args);
    void after(String serviceName, int instance, int methodIndex, Object[] args);
}
