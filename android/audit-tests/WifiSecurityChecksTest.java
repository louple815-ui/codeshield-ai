package ai.codeshield;

import java.util.List;

public final class WifiSecurityChecksTest {
    public static void main(String[] args) {
        check("Ouvert".equals(WifiSecurityChecks.securityType("[ESS]")), "open beacon");
        check("WEP".equals(WifiSecurityChecks.securityType("[WEP][ESS]")), "WEP beacon");
        check("WPA2".equals(WifiSecurityChecks.securityType("[WPA2-PSK-CCMP][ESS]")), "WPA2 beacon");
        check("WPA3".equals(WifiSecurityChecks.securityType("[WPA3-SAE-CCMP][ESS]")), "WPA3 beacon");
        check(
                "WPA2/WPA3 (transition annoncée)".equals(
                        WifiSecurityChecks.securityType("[WPA2-PSK+SAE-CCMP][ESS]")
                ),
                "transition beacon"
        );
        check("Indéterminé".equals(WifiSecurityChecks.securityType("")), "missing capabilities");
        check(WifiSecurityChecks.channelFromFrequency(2412) == 1, "2.4 GHz channel");
        check(WifiSecurityChecks.channelFromFrequency(5180) == 36, "5 GHz channel");
        check(WifiSecurityChecks.channelFromFrequency(5975) == 5, "6 GHz channel");
        check(WifiSecurityChecks.channelFromFrequency(1234) == -1, "unknown channel");
        check(WifiSecurityChecks.visibleValue("<unknown ssid>", "<unknown ssid>") == null, "redacted SSID");

        WifiSecurityChecks.AccessPoint open = new WifiSecurityChecks.AccessPoint(
                "network", "00:11:22:33:44:55", 2412, -54, 1000, "[ESS]"
        );
        List<String> notes = WifiSecurityChecks.recommendations(open);
        check(!notes.isEmpty() && notes.get(0).contains("VPN"), "open network recommendation");
        System.out.println("Wi-Fi audit checks passed.");
    }

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError("Failed Wi-Fi audit check: " + name);
    }
}
