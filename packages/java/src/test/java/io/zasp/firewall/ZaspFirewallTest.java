package io.zasp.firewall;

import org.junit.jupiter.api.Test;

/**
 * Smoke and cross-language parity tests for {@link ZaspFirewall} backed by {@code libzasp_ffi}.
 */
class ZaspFirewallTest {

    @Test
    void sqlShellPathSsrfGuardrailsAndMcpMatchZaspCore() {
        ZaspFirewallSmokeSuite.assertCoreSinksAndPolicy();
    }

    @Test
    void missingLibraryAndClosedEngineFailOpenCleanly() {
        ZaspFirewallSmokeSuite.assertMissingLibraryAndClosedEngineFailOpen();
    }
}
