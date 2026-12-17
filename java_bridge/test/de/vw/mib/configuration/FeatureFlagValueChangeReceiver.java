package de.vw.mib.configuration;

/**
 * Test-only stub for VW MH2p P2878 FeatureFlagValueChangeReceiver
 * (compiled into build/test only, never packaged into VWHicarBridge.jar).
 */
public interface FeatureFlagValueChangeReceiver {
    void receiveFeatureFlagValue(int flagId, boolean value);
}
