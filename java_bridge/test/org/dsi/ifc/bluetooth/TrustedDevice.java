package org.dsi.ifc.bluetooth;

public class TrustedDevice {
    public String deviceName;
    public String deviceAddress;
    public int deviceRole;
    public int activeServiceTypes;

    public TrustedDevice() {
    }

    public TrustedDevice(String name, String addr, int activeServices) {
        this.deviceName = name;
        this.deviceAddress = addr;
        this.activeServiceTypes = activeServices;
    }

    public String getDeviceName() {
        return deviceName;
    }

    public String getDeviceAddress() {
        return deviceAddress;
    }

    public int getActiveServiceTypes() {
        return activeServiceTypes;
    }
}
