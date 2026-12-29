package ai.codeshield;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

public final class OfflineCodeAnalyzer {
    public static final int MAX_SOURCE_CHARS = 500_000;
    public static final int MAX_FINDINGS = 200;

    public static final class Rule {
        public final String id;
        public final String title;
        public final String severity;
        public final String explanation;
        public final String recommendation;
        public final String reference;
        private final Pattern pattern;

        private Rule(
                String id,
                String title,
                String severity,
                String expression,
                String explanation,
                String recommendation,
                String reference
        ) {
            this.id = id;
            this.title = title;
            this.severity = severity;
            this.pattern = Pattern.compile(expression);
            this.explanation = explanation;
            this.recommendation = recommendation;
            this.reference = reference;
        }
    }

    public static final class Finding {
        public final Rule rule;
        public final int line;
        public final String evidence;
        public final String path;

        private Finding(Rule rule, String path, int line, String evidence) {
            this.rule = rule;
            this.path = path;
            this.line = line;
            this.evidence = evidence;
        }
    }

    private static final List<Rule> RULES;

    static {
        List<Rule> rules = new ArrayList<>();
        rules.add(new Rule(
                "android.secret.hardcoded",
                "Secret potentiellement codé en dur",
                "Élevée",
                "(?i)\\b(?:api[_-]?key|client[_-]?secret|password|passwd|secret|access[_-]?token)\\b\\s*[:=]\\s*[\\\"'][^\\\"'\\s]{8,}[\\\"']",
                "Une chaîne ressemblant à un secret est affectée directement dans le code. Une correspondance doit être vérifiée : elle peut être une valeur de test ou un faux positif.",
                "Ne stockez pas de secret dans l’application cliente. Révoquez toute vraie clé publiée et utilisez un service serveur ou un mécanisme de configuration adapté.",
                "OWASP MASVS-STORAGE / MASTG"
        ));
        rules.add(new Rule(
                "android.network.cleartext",
                "Trafic HTTP en clair autorisé",
                "Élevée",
                "(?i)android:usesCleartextTraffic\\s*=\\s*[\\\"']true[\\\"']",
                "La configuration Android autorise potentiellement des connexions HTTP sans chiffrement.",
                "Désactivez le trafic en clair pour les versions distribuées et utilisez HTTPS avec validation normale des certificats.",
                "OWASP MASVS-NETWORK / MASTG"
        ));
        rules.add(new Rule(
                "android.network.ssl-bypass",
                "Vérification TLS potentiellement contournée",
                "Critique",
                "(?i)(?:onReceivedSslError\\s*\\([^\\n]*\\)\\s*\\{[^}]*\\bhandler\\s*\\.\\s*proceed\\s*\\(|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\\s*\\([^\\n]*ALLOW_ALL)",
                "La ligne correspond à un motif qui peut accepter un certificat TLS invalide ou un nom d’hôte inattendu.",
                "N’acceptez jamais les erreurs de certificat en production. Laissez la plateforme valider la chaîne TLS et corrigez la configuration du serveur.",
                "OWASP MASVS-NETWORK / MASTG"
        ));
        rules.add(new Rule(
                "android.webview.javascript",
                "JavaScript activé dans une WebView",
                "Moyenne",
                "\\.setJavaScriptEnabled\\s*\\(\\s*true\\s*\\)",
                "JavaScript augmente la surface d’attaque d’une WebView, notamment si son contenu ou ses interfaces ne sont pas maîtrisés.",
                "Désactivez JavaScript s’il n’est pas indispensable. Si nécessaire, chargez uniquement du contenu de confiance et auditez les interfaces natives exposées.",
                "OWASP MASVS-PLATFORM / MASTG"
        ));
        rules.add(new Rule(
                "android.webview.file-access",
                "Accès aux fichiers activé dans une WebView",
                "Élevée",
                "\\.setAllowFileAccess\\s*\\(\\s*true\\s*\\)",
                "L’accès aux fichiers locaux depuis une WebView peut exposer des données ou élargir les conséquences d’un contenu non fiable.",
                "Désactivez l’accès aux fichiers si inutile et n’affichez pas de contenu non fiable dans la même WebView.",
                "OWASP MASVS-PLATFORM / MASTG"
        ));
        rules.add(new Rule(
                "android.sql.concatenation",
                "Requête SQL construite par concaténation",
                "Élevée",
                "(?i)\\b(?:rawQuery|execSQL)\\s*\\([^\\n;]*\\+",
                "Une valeur concaténée dans une requête peut modifier sa structure si elle provient d’une entrée contrôlable.",
                "Utilisez les paramètres liés de SQLite et les API de requête structurées au lieu de concaténer des valeurs.",
                "OWASP MASVS-CODE / MASTG"
        ));
        rules.add(new Rule(
                "android.crypto.weak-hash",
                "Algorithme de hachage obsolète",
                "Moyenne",
                "(?i)MessageDigest\\s*\\.\\s*getInstance\\s*\\(\\s*[\\\"'](?:MD5|SHA-?1)[\\\"']",
                "MD5 et SHA-1 ne conviennent pas aux usages cryptographiques sensibles.",
                "Choisissez une primitive moderne adaptée au besoin. Pour les mots de passe, utilisez un mécanisme dédié de dérivation de clé côté serveur.",
                "OWASP MASVS-CRYPTO / MASTG"
        ));
        rules.add(new Rule(
                "android.backup.enabled",
                "Sauvegarde Android explicitement activée",
                "Moyenne",
                "(?i)android:allowBackup\\s*=\\s*[\\\"']true[\\\"']",
                "Les données de l’application peuvent être incluses dans les mécanismes de sauvegarde Android selon la version et la configuration.",
                "Définissez une politique de sauvegarde explicite et excluez les données sensibles selon les règles de sauvegarde Android.",
                "OWASP MASVS-STORAGE / MASTG"
        ));
        rules.add(new Rule(
                "android.component.exported",
                "Composant Android exporté",
                "Moyenne",
                "(?i)android:exported\\s*=\\s*[\\\"']true[\\\"']",
                "Un composant exporté peut être appelé depuis d’autres applications. L’export peut être intentionnel mais doit être contrôlé.",
                "Vérifiez les filtres d’intention, limitez l’exposition et protégez les composants sensibles avec des permissions appropriées.",
                "OWASP MASVS-PLATFORM / MASTG"
        ));
        rules.add(new Rule(
                "android.log.sensitive",
                "Donnée sensible potentiellement journalisée",
                "Moyenne",
                "(?i)\\bLog\\s*\\.\\s*[vdiwe]\\s*\\([^\\n]*\\b(?:password|passwd|token|secret|api[_-]?key)\\b",
                "Une instruction de journalisation semble inclure un nom de donnée sensible.",
                "Retirez les secrets des journaux, y compris les journaux de débogage distribués, et évitez les données personnelles dans les traces.",
                "OWASP MASVS-STORAGE / MASTG"
        ));
        RULES = Collections.unmodifiableList(rules);
    }

    private OfflineCodeAnalyzer() {}

    public static List<Rule> rules() {
        return RULES;
    }

    public static List<Finding> analyze(String path, String source) {
        if (source == null) throw new IllegalArgumentException("Le code source est requis.");
        if (source.length() > MAX_SOURCE_CHARS) {
            throw new IllegalArgumentException("Limite hors ligne : 500 000 caractères par fichier.");
        }
        String safePath = path == null || path.trim().isEmpty() ? "extrait" : path.trim();
        List<Finding> findings = new ArrayList<>();
        String[] lines = source.split("\\R", -1);
        for (int lineNumber = 0; lineNumber < lines.length && findings.size() < MAX_FINDINGS; lineNumber++) {
            String line = lines[lineNumber];
            for (Rule rule : RULES) {
                if (findings.size() >= MAX_FINDINGS) break;
                java.util.regex.Matcher matcher = rule.pattern.matcher(line);
                if (matcher.find()) {
                    findings.add(new Finding(
                            rule,
                            safePath,
                            lineNumber + 1,
                            matcher.group().trim()
                    ));
                }
            }
        }
        return findings;
    }
}
