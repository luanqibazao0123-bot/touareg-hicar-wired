package org.dsi.ifc.audio;

import org.dsi.ifc.base.DSIListener;

/**
 * Test-only stub for VW MH2p P2878 org.dsi.ifc.audio.DSIAudioManagementListener
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public interface DSIAudioManagementListener extends DSIListener {
    void updateActiveConnection(int connection, int terminal, int validFlag);
    void updateActiveEntertainmentConnection(int connection, int terminal, int validFlag);
    void updateAMAvailable(int available, int validFlag);
    void fadedIn(int connection, int amplifier);
    void startConnection(int connection, int amplifier);
    void stopConnection(int connection, int amplifier);
    void pauseConnection(int connection, int amplifier);
    void errorConnection(int connection, int amplifier, int errorCode);
}
