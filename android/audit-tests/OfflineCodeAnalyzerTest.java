package ai.codeshield;

import java.util.List;

public final class OfflineCodeAnalyzerTest {
    public static void main(String[] args) {
        detectsHardcodedSecretWithLocation();
        detectsAndroidConfigurationAndWebViewRisks();
        detectsSqlAndWeakHash();
        detectsTlsExportAndSensitiveLogs();
        leavesSafeExamplesWithoutMatches();
        enforcesInputLimit();
        boundsFindingCount();
        System.out.println("Offline code analyzer checks passed (" + OfflineCodeAnalyzer.rules().size() + " rules).");
    }

    private static void detectsHardcodedSecretWithLocation() {
        List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze(
                "Login.java",
                "class Login {\n  String apiKey = \"EXAMPLE_ONLY_123456\";\n}"
        );
        check(findings.size() == 1, "hardcoded secret finding count");
        check("android.secret.hardcoded".equals(findings.get(0).rule.id), "hardcoded secret rule");
        check("Login.java".equals(findings.get(0).path) && findings.get(0).line == 2, "finding location");
    }

    private static void detectsAndroidConfigurationAndWebViewRisks() {
        List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze(
                "AndroidManifest.xml",
                "<application android:usesCleartextTraffic=\"true\" android:allowBackup=\"true\" />\n"
                        + "webView.getSettings().setJavaScriptEnabled(true);\n"
                        + "webView.getSettings().setAllowFileAccess(true);"
        );
        check(has(findings, "android.network.cleartext"), "cleartext configuration");
        check(has(findings, "android.backup.enabled"), "backup configuration");
        check(has(findings, "android.webview.javascript"), "WebView JavaScript");
        check(has(findings, "android.webview.file-access"), "WebView file access");
    }

    private static void detectsSqlAndWeakHash() {
        List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze(
                "Store.java",
                "db.rawQuery(\"SELECT * FROM users WHERE name=\" + userName, null);\n"
                        + "MessageDigest.getInstance(\"MD5\");"
        );
        check(has(findings, "android.sql.concatenation"), "SQL concatenation");
        check(has(findings, "android.crypto.weak-hash"), "weak hash");
    }

    private static void detectsTlsExportAndSensitiveLogs() {
        List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze(
                "Security.java",
                "hostnameVerifier.setHostnameVerifier(ALLOW_ALL_HOSTNAME_VERIFIER);\n"
                        + "<activity android:exported=\"true\" />\n"
                        + "Log.d(TAG, \"token=\" + token);"
        );
        check(has(findings, "android.network.ssl-bypass"), "TLS bypass");
        check(has(findings, "android.component.exported"), "exported component");
        check(has(findings, "android.log.sensitive"), "sensitive log");
    }

    private static void leavesSafeExamplesWithoutMatches() {
        List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze(
                "Safe.java",
                "String query = \"SELECT * FROM users WHERE name = ?\";\n"
                        + "db.rawQuery(query, new String[] { userName });\n"
                        + "MessageDigest.getInstance(\"SHA-256\");"
        );
        check(findings.isEmpty(), "safe SQL and hash example");
    }

    private static void enforcesInputLimit() {
        boolean rejected = false;
        try {
            OfflineCodeAnalyzer.analyze("large.java", repeat('x', OfflineCodeAnalyzer.MAX_SOURCE_CHARS + 1));
        } catch (IllegalArgumentException expected) {
            rejected = expected.getMessage().contains("500 000");
        }
        check(rejected, "source size limit");
    }

    private static void boundsFindingCount() {
        StringBuilder source = new StringBuilder();
        for (int i = 0; i < OfflineCodeAnalyzer.MAX_FINDINGS + 25; i++) {
            source.append("<application android:allowBackup=\"true\" />\n");
        }
        List<OfflineCodeAnalyzer.Finding> findings = OfflineCodeAnalyzer.analyze("AndroidManifest.xml", source.toString());
        check(findings.size() == OfflineCodeAnalyzer.MAX_FINDINGS, "finding count limit");
    }

    private static String repeat(char value, int count) {
        StringBuilder result = new StringBuilder(count);
        for (int i = 0; i < count; i++) result.append(value);
        return result.toString();
    }

    private static boolean has(List<OfflineCodeAnalyzer.Finding> findings, String ruleId) {
        for (OfflineCodeAnalyzer.Finding finding : findings) {
            if (ruleId.equals(finding.rule.id)) return true;
        }
        return false;
    }

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError("Failed offline analyzer check: " + name);
    }
}
