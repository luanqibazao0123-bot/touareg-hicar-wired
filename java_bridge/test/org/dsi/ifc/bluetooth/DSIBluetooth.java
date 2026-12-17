package org.dsi.ifc.bluetooth;

import org.dsi.ifc.base.DSIListener;

public interface DSIBluetooth {
    int ATTR_PIMDEVICE = 5;
    int ATTR_DISCOVEREDDEVICES = 6;
    int ATTR_SERVICEREQUESTSTATE = 9;
    int ATTR_TRUSTEDDEVICES = 14;
    int SERVICETYPE_TELEPHONY_HFP_HF = 0x00000010;
    int SERVICETYPE_TELEPHONY_HANDSET = 0x00000020;
    int SERVICETYPE_TELEPHONY_HEADSET = 0x00000040;

    void setNotification(int[] attrs, DSIListener listener);
    void clearNotification(int[] attrs, DSIListener listener);
    void requestDisconnectService(String deviceAddress, int serviceType);
    void requestConnectService(String deviceAddress, int serviceType, String pin);
    void requestReconnectSuspend(boolean suspend);
}
