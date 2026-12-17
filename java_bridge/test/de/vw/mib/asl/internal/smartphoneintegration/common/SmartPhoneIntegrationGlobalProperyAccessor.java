package de.vw.mib.asl.internal.smartphoneintegration.common;

/**
 * Test-only stub for VW MH2p P2878 SmartPhoneIntegrationGlobalProperyAccessor
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public final class SmartPhoneIntegrationGlobalProperyAccessor {
    private static final SmartPhoneIntegrationGlobalProperyAccessor INSTANCE =
        new SmartPhoneIntegrationGlobalProperyAccessor();

    public static final int CONST_CONNECTIONSTATE_IDLE = 0;

    public static volatile Object currentConnectedDevice = null;
    public static volatile Object currentConnectedDeviceASLExtended = null;
    public static volatile int dsiConnectionState = 0;
    public static volatile int currentConnectionState = -1;
    public static volatile Object tempDsiDevicelist = null;
    public static volatile boolean carLifeSWaP = true;
    public static volatile int connStateCalls = 0;
    public static volatile boolean mirrorlinkDIAG = true;
    public static volatile boolean mirrorlinkSWaP = true;
    public static volatile int setMirrorlinkDiagCalls = 0;
    public static volatile int setMirrorlinkSwapCalls = 0;
    public static volatile boolean throwOnSetMirrorlinkDiag = false;
    public static volatile boolean throwOnSetMirrorlinkSwap = false;

    public static void reset() {
        currentConnectedDevice = null;
        currentConnectedDeviceASLExtended = null;
        dsiConnectionState = 0;
        currentConnectionState = -1;
        tempDsiDevicelist = null;
        carLifeSWaP = true;
        connStateCalls = 0;
        mirrorlinkDIAG = true;
        mirrorlinkSWaP = true;
        setMirrorlinkDiagCalls = 0;
        setMirrorlinkSwapCalls = 0;
        throwOnSetMirrorlinkDiag = false;
        throwOnSetMirrorlinkSwap = false;
    }

    public static SmartPhoneIntegrationGlobalProperyAccessor getInstance() {
        return INSTANCE;
    }

    public Object getCurrentConnectedDevice() {
        return currentConnectedDevice;
    }

    public Object getCurrentConnectedDeviceASLExtended() {
        return currentConnectedDeviceASLExtended;
    }

    public int getDsiConnectionState() {
        connStateCalls++;
        return dsiConnectionState;
    }

    public int getCurrentConnectionState() {
        return currentConnectionState;
    }

    public Object getTempDsiDevicelist() {
        return tempDsiDevicelist;
    }

    public boolean isCarLifeSWaP() {
        return carLifeSWaP;
    }

    public boolean isMirrorlinkDIAG() {
        return mirrorlinkDIAG;
    }

    public void setMirrorlinkDIAG(boolean enabled) {
        setMirrorlinkDiagCalls++;
        if (throwOnSetMirrorlinkDiag) {
            throw new RuntimeException("simulated setMirrorlinkDIAG failure");
        }
        mirrorlinkDIAG = enabled;
    }

    public boolean isMirrorlinkSWaP() {
        return mirrorlinkSWaP;
    }

    public void setMirrorlinkSWaP(boolean enabled) {
        setMirrorlinkSwapCalls++;
        if (throwOnSetMirrorlinkSwap) {
            throw new RuntimeException("simulated setMirrorlinkSWaP failure");
        }
        mirrorlinkSWaP = enabled;
    }

    public static final class FakeDevice {
        public final int deviceID;
        public final String deviceName;
        public final String deviceAddress;

        public FakeDevice(int id, String name, String addr) {
            this.deviceID = id;
            this.deviceName = name;
            this.deviceAddress = addr;
        }

        public int getDeviceID() {
            return deviceID;
        }

        public String getDeviceAddress() {
            return deviceAddress;
        }
    }

    public static final class FakeExtendedDevice {
        public final FakeDevice device;

        public FakeExtendedDevice(FakeDevice device) {
            this.device = device;
        }
    }
}
