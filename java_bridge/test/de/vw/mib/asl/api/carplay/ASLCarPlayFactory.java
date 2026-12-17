package de.vw.mib.asl.api.carplay;

/**
 * Test-only stub for VW MH2p P2878 ASLCarPlayFactory
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public final class ASLCarPlayFactory {
    public static volatile boolean throwOnGetApi = false;
    public static volatile boolean throwNoClassDefOnGetApi = false;
    public static volatile boolean throwOnGetServices = false;
    public static volatile boolean throwOnIsActive = false;
    public static volatile boolean throwNpeOnIsActive = false;
    public static volatile boolean returnNullApi = false;
    public static volatile boolean returnNullServices = false;
    public static volatile boolean carPlayActive = false;
    public static volatile boolean ready = true;
    public static volatile int getApiCalls = 0;
    public static volatile int getServicesCalls = 0;
    public static volatile int isActiveCalls = 0;
    public static volatile int isReadyCalls = 0;

    public static void reset() {
        throwOnGetApi = false;
        throwNoClassDefOnGetApi = false;
        throwOnGetServices = false;
        throwOnIsActive = false;
        throwNpeOnIsActive = false;
        returnNullApi = false;
        returnNullServices = false;
        carPlayActive = false;
        ready = true;
        getApiCalls = 0;
        getServicesCalls = 0;
        isActiveCalls = 0;
        isReadyCalls = 0;
    }

    public static Api getCarPlayApi() {
        getApiCalls++;
        if (throwNoClassDefOnGetApi) {
            throw new NoClassDefFoundError("simulated missing ASLCarPlayApi dependency");
        }
        if (throwOnGetApi) {
            throw new RuntimeException("simulated ASLCarPlayFactory.getCarPlayApi failure");
        }
        if (returnNullApi) {
            return null;
        }
        return new Api();
    }

    public static final class Api {
        public Services getServices() {
            getServicesCalls++;
            if (throwOnGetServices) {
                throw new RuntimeException("simulated ASLCarPlayApi.getServices failure");
            }
            if (returnNullServices) {
                return null;
            }
            return new Services();
        }
    }

    public static final class Services {
        public boolean isReady() {
            isReadyCalls++;
            return ready;
        }

        public boolean isCarPlayActive() {
            isActiveCalls++;
            if (throwNpeOnIsActive) {
                throw new NullPointerException("simulated boot-time uninitialized ASLCarPlayServices");
            }
            if (throwOnIsActive) {
                throw new IllegalStateException("simulated ASLCarPlayServices.isCarPlayActive failure");
            }
            return carPlayActive;
        }
    }
}
