package org.dsi.ifc.bluetooth;

import org.dsi.ifc.base.DSIListener;

public interface DSIBluetoothListener extends DSIListener {
    void updateTrustedDevices(TrustedDevice[] devices, int validFlag);
}
