package de.vw.mib.asl.framework.internal.framework;

/**
 * Test-only stub for VW MH2p P2878 ServiceManager static fallback holder
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public final class ServiceManager {
    public static volatile Object aslPropertyManager = null;
    public static volatile Object configManagerDiag = null;

    public static void reset() {
        aslPropertyManager = null;
        configManagerDiag = null;
    }
}
