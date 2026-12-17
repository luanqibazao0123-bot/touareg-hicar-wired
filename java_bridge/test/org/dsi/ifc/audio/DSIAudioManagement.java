package org.dsi.ifc.audio;

import org.dsi.ifc.base.DSIListener;

/**
 * Test-only stub for VW MH2p P2878 org.dsi.ifc.audio.DSIAudioManagement
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public interface DSIAudioManagement {
    int ATTR_ACTIVECONNECTION = 1;
    int ATTR_ACTIVEENTERTAINMENTCONNECTION = 2;
    int ATTR_AMAVAILABLE = 3;

    void setNotification(int[] attrs, DSIListener listener);
    void clearNotification(int[] attrs, DSIListener listener);
    void requestConnection(int connection, int amplifier, int channel);
    void fadeToConnection(int connection, int amplifier);
    void releaseConnection(int connection, int amplifier);
    void getActiveConnection(int amplifier);
    void getActiveEntertainmentConnection(int amplifier);
}
