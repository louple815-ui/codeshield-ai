package ai.codeshield;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class WifiSecurityChecks {
    public static final class AccessPoint {
        public final String ssid;
        public final String bssid;
        public final int frequencyMhz;
        public final int signalDbm;
        public final long observedAtMillis;
        public final String capabilities;
        public final String security;

        public AccessPoint(
                String ssid,
                String bssid,
                int frequencyMhz,
                int signalDbm,
                long observedAtMillis,
                String capabilities
        ) {
            this.ssid = visibleValue(ssid, "<unknown ssid>");
            this.bssid = visibleValue(bssid, "02:00:00:00:00:00");
            this.frequencyMhz = frequencyMhz;
            this.signalDbm = signalDbm;
            this.observedAtMillis = observedAtMillis;
            this.capabilities = capabilities == null ? "" : capabilities;
            this.security = securityType(this.capabilities);
        }
    }

    private WifiSecurityChecks() {}

    public static String securityType(String capabilities) {
        if (capabilities == null || capabilities.trim().isEmpty()) return "Indéterminé";
        String caps = capabilities.toUpperCase(Locale.ROOT);
        if (caps.contains("WEP")) return "WEP";
        if (caps.contains("SAE") && caps.contains("WPA2")) return "WPA2/WPA3 (transition annoncée)";
        if (caps.contains("SAE") || caps.contains("WPA3")) return "WPA3";
        if (caps.contains("OWE")) return "OWE (ouvert chiffré)";
        if (caps.contains("WPA2")) return "WPA2";
        if (caps.contains("WPA")) return "WPA";
        if (caps.contains("EAP")) return "WPA-Enterprise (version inconnue)";
        if (caps.matches("\\s*(\\[\\s*(ESS|IBSS)\\s*\\]\\s*)+")) return "Ouvert";
        return "Indéterminé";
    }

    public static List<String> recommendations(AccessPoint point) {
        List<String> notes = new ArrayList<>();
        String caps = point.capabilities.toUpperCase(Locale.ROOT);
        switch (point.security) {
            case "Ouvert":
                notes.add("Aucun mécanisme d’authentification chiffrée n’est annoncé. Évitez les échanges sensibles ou utilisez un VPN de confiance.");
                break;
            case "WEP":
                notes.add("WEP est obsolète et cassable. Remplacez-le par WPA3-Personal ou WPA2-AES.");
                break;
            case "WPA":
                notes.add("WPA est ancien. Préférez WPA3-Personal ou au minimum WPA2-AES.");
                break;
            case "WPA2":
                if (caps.contains("TKIP")) {
                    notes.add("TKIP est un chiffrement ancien. Configurez WPA2-AES/CCMP ou WPA3.");
                } else {
                    notes.add("WPA2 est annoncé; le scan ne peut pas vérifier la phrase secrète ni la configuration complète. Préférez WPA3 si disponible.");
                }
                break;
            case "WPA3":
                notes.add("WPA3 est annoncé par le point d’accès. Ce scan passif ne vérifie ni la phrase secrète ni la configuration réelle du routeur.");
                break;
            case "WPA2/WPA3 (transition annoncée)":
                notes.add("Les capacités annoncent un mode de transition WPA2/WPA3. Le scan ne confirme pas le mode réellement négocié par les clients.");
                break;
            case "OWE (ouvert chiffré)":
                notes.add("OWE chiffre individuellement le lien sans authentifier le propriétaire du réseau. Vérifiez le réseau avant tout échange sensible.");
                break;
            case "WPA-Enterprise (version inconnue)":
                notes.add("La version exacte n’est pas déterminable à partir des capacités reçues. Vérifiez le protocole et la validation du certificat auprès de l’administrateur.");
                break;
            default:
                notes.add("Le protocole n’est pas déterminable à partir des capacités radio reçues; aucune conclusion de sécurité n’est déduite.");
                break;
        }
        return notes;
    }

    public static int channelFromFrequency(int frequencyMhz) {
        if (frequencyMhz == 2484) return 14;
        if (frequencyMhz >= 2412 && frequencyMhz <= 2472 && (frequencyMhz - 2407) % 5 == 0) {
            return (frequencyMhz - 2407) / 5;
        }
        if (frequencyMhz >= 5000 && frequencyMhz < 5925 && frequencyMhz % 5 == 0) {
            return (frequencyMhz - 5000) / 5;
        }
        if (frequencyMhz >= 5955 && frequencyMhz <= 7115 && (frequencyMhz - 5950) % 5 == 0) {
            return (frequencyMhz - 5950) / 5;
        }
        return -1;
    }

    public static String visibleValue(String value, String unavailableMarker) {
        if (value == null || value.trim().isEmpty() || value.equalsIgnoreCase(unavailableMarker)) return null;
        return value;
    }
}
