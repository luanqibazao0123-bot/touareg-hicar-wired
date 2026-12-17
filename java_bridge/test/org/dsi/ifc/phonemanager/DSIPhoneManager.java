package org.dsi.ifc.phonemanager;

import org.dsi.ifc.base.DSIListener;

public interface DSIPhoneManager {
    int ATTR_KNOWNDEVICES = 2;
    int ATTR_DISCOVEREDDEVICES = 3;
    int SERVICETYPE_TELEPHONY_HFP = 1;
    int SERVICESTATE_NOT_SUPPORTED = 0;
    int SERVICESTATE_SUPPORTED = 2;
    int SERVICESTATE_CONNECTING = 3;
    int SERVICESTATE_CONNECTED = 4;

    void setNotification(int[] attrs, DSIListener listener);
    void clearNotification(int[] attrs, DSIListener listener);
    void requestDisconnectService(String deviceId, int serviceType);
    void requestConnectService(String deviceId, int serviceType, String pin);
    void requestReconnectSuspend(boolean suspend);
}
