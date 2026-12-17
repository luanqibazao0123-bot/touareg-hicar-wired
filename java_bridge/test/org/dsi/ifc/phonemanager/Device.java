package org.dsi.ifc.phonemanager;

public class Device {
    public String uniqueDeviceID;
    public String btDeviceAddress;
    public int serviceStateHFP;
    public int serviceStateA2DP;

    public Device() {
    }

    public Device(String uniqueDeviceID, String btDeviceAddress, int serviceStateHFP) {
        this.uniqueDeviceID = uniqueDeviceID;
        this.btDeviceAddress = btDeviceAddress;
        this.serviceStateHFP = serviceStateHFP;
    }

    public String getUniqueDeviceID() {
        return uniqueDeviceID;
    }

    public String getBtDeviceAddress() {
        return btDeviceAddress;
    }

    public int getServiceStateHFP() {
        return serviceStateHFP;
    }
}
