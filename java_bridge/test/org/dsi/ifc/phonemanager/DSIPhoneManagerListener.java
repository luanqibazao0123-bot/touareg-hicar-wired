package org.dsi.ifc.phonemanager;

import org.dsi.ifc.base.DSIListener;

public interface DSIPhoneManagerListener extends DSIListener {
    void updateKnownDevices(Device[] devices, int validFlag);
}
