package de.vw.mib.asl.framework.internal.framework.dsi.util;

/**
 * Test-only stub for VW MH2p P2878 DSI Utils reflection lookup
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public final class Utils {
    public static final int SPI_TYPE_IDX = 42;
    public static final int MID_UPDATE_DEVICES = 101;
    public static final int MID_UPDATE_CONN_STATE = 102;
    public static final int MID_UPDATE_SWAP_STATUS = 103;

    public static volatile boolean returnNegativeMid = false;

    public static void reset() {
        returnNegativeMid = false;
    }

    public static int getTypeIndex(String serviceClassName) {
        if ("org.dsi.ifc.smartphoneintegration.DSISmartphoneIntegration".equals(serviceClassName)) {
            return SPI_TYPE_IDX;
        }
        return -1;
    }

    public static int getListenerMethodIndex(int typeIdx, String methodName, Class[] paramTypes) {
        if (returnNegativeMid || typeIdx != SPI_TYPE_IDX) return -1;
        if ("updateDiscoveredDevices".equals(methodName)) return MID_UPDATE_DEVICES;
        if ("updateDeviceConnectionState".equals(methodName)) return MID_UPDATE_CONN_STATE;
        if ("updateSWaPStatus".equals(methodName)) return MID_UPDATE_SWAP_STATUS;
        return -1;
    }

    public static String getRuntimeListenerMethodName(int typeIdx, int methodId) {
        if (typeIdx != SPI_TYPE_IDX) return null;
        if (methodId == MID_UPDATE_DEVICES) return "updateDiscoveredDevices";
        if (methodId == MID_UPDATE_CONN_STATE) return "updateDeviceConnectionState";
        if (methodId == MID_UPDATE_SWAP_STATUS) return "updateSWaPStatus";
        return null;
    }
}
